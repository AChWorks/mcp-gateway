<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\AdministratorPasswordConfirmation;
use App\Domain\Access\GatewayPermission;
use App\Http\Controllers\Controller;
use App\Infrastructure\Activity\ActivityAttribution;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Infrastructure\OAuth\DcrProviders;
use App\Models\User;
use App\Support\CorrelationId;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\View\View;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;

final class OAuthClientAuthorizationsController extends Controller
{
    public function index(Request $request, ClientProfileRegistry $profiles): View
    {
        // Unlike individual MCP access, the registry spans every local user's
        // grants. View/revoke must not leak to ordinary Operators or Viewers.
        Gate::authorize(GatewayPermission::SecurityManage->value);

        $validated = $request->validate([
            'profile' => ['nullable', 'string', 'max:48', 'regex:/^[a-z][a-z0-9_-]*$/D'],
        ]);
        $profileKey = $validated['profile'] ?? null;

        // Historic DCR tombstones are permanent by design. Do not load every
        // profile into Admin memory or HTML as their count grows over time.
        $dcrPage = DB::table('oauth_dcr_clients as clients')
            ->join('oauth_client_profiles as bindings', 'bindings.profile_key', '=', 'clients.profile_key')
            ->whereColumn('clients.client_id', 'bindings.client_id')
            ->whereIn('bindings.auth_strategy', DcrProviders::STRATEGIES)
            ->when(is_string($profileKey), static fn ($query) => $query->where('clients.profile_key', $profileKey))
            ->select([
                'clients.profile_key', 'clients.client_id', 'clients.display_name',
                'clients.retired_at', 'bindings.disabled_at', 'bindings.auth_strategy',
            ])
            ->orderByDesc('clients.created_at')
            ->orderByDesc('clients.client_id')
            ->simplePaginate(50, pageName: 'clients_page')
            ->withQueryString();

        $configured = $profiles->configured();
        foreach ($dcrPage->items() as $client) {
            $configured[$client->profile_key] = [
                'key' => (string) $client->profile_key,
                'client_id' => (string) $client->client_id,
                'display_name' => (string) $client->display_name,
                'strategy' => (string) $client->auth_strategy,
                'enabled' => true,
                'retired' => $client->retired_at !== null,
            ];
        }
        $registered = DB::table('oauth_client_profiles')
            ->whereIn('profile_key', array_keys($configured))
            ->get(['profile_key', 'client_id', 'auth_strategy', 'disabled_at'])
            ->keyBy('profile_key');

        $authorizations = DB::table('oauth_authorizations as grants')
            ->join('users', 'users.id', '=', 'grants.user_id')
            ->select([
                'grants.id',
                'grants.client_id',
                'grants.client_profile_key',
                'grants.client_profile_generation',
                'grants.resource',
                'grants.revoked_at',
                'grants.created_at',
                'users.email as user_email',
            ])
            ->when(is_string($profileKey), static fn ($query) => $query->where('grants.client_profile_key', $profileKey))
            ->orderByDesc('grants.created_at')
            ->orderByDesc('grants.id')
            ->simplePaginate(50)
            ->withQueryString();

        return view('admin.oauth-clients.index', [
            'profiles' => $configured,
            'registered' => $registered,
            'dcrPage' => $dcrPage,
            'authorizations' => $authorizations,
            'profileFilter' => $profileKey,
        ]);
    }

    public function revoke(
        Request $request,
        string $authorization,
        AdministratorPasswordConfirmation $confirmation,
        ActivityRecorder $activity,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::SecurityManage->value);
        $confirmation->confirm($request);

        if (preg_match('/^[0-9A-HJKMNP-TV-Z]{26}$/D', $authorization) !== 1) {
            throw new NotFoundHttpException;
        }

        $actor = $request->user();
        abort_unless($actor instanceof User, 403);
        DB::transaction(static function () use ($authorization, $actor, $activity): void {
            $row = DB::table('oauth_authorizations')
                ->where('id', $authorization)
                ->lockForUpdate()
                ->first(['client_id', 'client_profile_key', 'revoked_at']);

            if ($row === null) {
                throw new NotFoundHttpException;
            }

            if ($row->revoked_at !== null) {
                return;
            }

            DB::table('oauth_authorizations')
                ->where('id', $authorization)
                ->whereNull('revoked_at')
                ->update(['revoked_at' => now(), 'updated_at' => now()]);

            $activity->recordRequired(
                CorrelationId::current(),
                'oauth-client-authorization-revoked',
                'success',
                attribution: ActivityAttribution::humanClientControl(
                    (int) $actor->getKey(), (string) $row->client_id, (string) $row->client_profile_key,
                ),
            );
        });

        return redirect()->route('admin.oauth-clients.index')
            ->with('status', __('Client authorization revoked; its tokens are no longer accepted.'));
    }
}
