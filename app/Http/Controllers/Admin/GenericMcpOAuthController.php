<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\AdministratorPasswordConfirmation;
use App\Application\Access\OperationAdmission;
use App\Application\Targets\GenericMcpOAuthAccess;
use App\Application\Targets\RestApiOperations;
use App\Application\Targets\RestOAuthAccess;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Http\Controllers\Controller;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpClient;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpOAuth;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Connectors\GenericRest\GenericRestOAuth;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Models\User;
use App\Support\OperationDiagnostics;
use Closure;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Gate;
use Illuminate\View\View;

final class GenericMcpOAuthController extends Controller
{
    public function __construct(
        private readonly GenericMcpOAuth $oauth,
        private readonly GenericMcpOAuthAccess $access,
        private readonly OperationAdmission $admission,
    ) {}

    public function account(Request $request, Target $target): View
    {
        [$actor, $guard] = $this->ownAccount($request, $target);

        return view('admin.targets.oauth-account', [
            'target' => $target, 'oauthStatus' => $this->accountOAuth($target)->status($target, $actor, $guard),
            'oauthTestAvailable' => $target->connector_type !== 'generic_rest' || GenericRestTargetConfig::forTarget($target)?->probe_path !== null,
        ]);
    }

    public function test(Request $request, Target $target, GenericMcpClient $client): RedirectResponse
    {
        [$actor, $guard] = $this->personal($request, $target);
        try {
            if ($target->connector_type === 'generic_rest') {
                $config = GenericRestTargetConfig::forTarget($target);
                if ($config === null || $config->probe_path === null) {
                    throw new OutboundRequestException('probe_unconfigured', 'Configure an optional known read-only GET path.', [], true);
                }
                $result = app(RestApiOperations::class)->execute($actor, $target->target_id, 'GET', $config->probe_path);
                if (! ($result['ok'] ?? false)) {
                    throw new OutboundRequestException($result['error']['code'] ?? 'upstream_http_error', 'Personal REST verification failed.');
                }

                return $this->accountRedirect($target)->with('status', __('Your configured GET verification succeeded.'));
            }
            $config = $this->oauth->configuration($target);
            $client->using($target, $config, null, $guard,
                fn (OutboundMcpConnection $connection, Closure $dispatch) => $client->page($connection, $dispatch), actor: $actor);

            return $this->accountRedirect($target)->with('status', __('Your account connection was verified using the live catalog. No tool was executed.'));
        } catch (OutboundMcpFailure|OutboundRequestException|UnsafeOutboundTarget $exception) {
            return $this->failure($target, $target->connector_type === 'generic_rest' ? 'rest-account-test' : 'generic-mcp-account-test', $exception->reason, false);
        }
    }

    public function disconnect(Request $request, Target $target): RedirectResponse
    {
        [$actor, $guard, $localGuard] = $this->ownAccount($request, $target);
        $request->validate(['confirm_disconnect' => ['required', 'in:yes']]);
        try {
            $active = $guard() && $this->personalMode($target);
            if ($active) {
                $result = $this->accountOAuth($target)->disconnect($target, $actor, $guard);
            } else {
                $this->accountOAuth($target)->disconnectLocal($target, $actor, $localGuard);
                $result = 'local_only';
            }

            return ($active ? $this->accountRedirect($target) : redirect()->route('admin.dashboard'))->with('status', $result === 'revoked'
                ? __('Your account was disconnected and the provider confirmed token revocation.')
                : __('Your account was disconnected locally. Remote token revocation is not confirmed; revoke access at the provider if necessary.'));
        } catch (OutboundRequestException|UnsafeOutboundTarget $exception) {
            return $this->failure($target, $target->connector_type === 'generic_rest' ? 'rest-account-disconnect' : 'generic-mcp-account-disconnect', $exception->reason, false);
        }
    }

    public function provider(Request $request, Target $target): View
    {
        $this->configure($request, $target);
        $review = $request->query('review');
        $candidate = is_string($review) ? $this->candidate($request, $target, $review) : null;
        // Never pass persisted client credentials or DCR history to Blade.
        $profile = DownstreamOAuthProfile::forTarget($target);
        $data = $profile->encrypted_profile ?? [];
        $summary = ['state' => $profile !== null && $profile->matches($target, $this->oauth->configuration($target)->binding_id)
            ? ($data['state'] ?? 'not_configured') : 'not_configured',
            'issuer' => $data['provider']['issuer'] ?? null, 'mode' => $data['mode'] ?? null];
        if (isset($candidate['issuer']) && $candidate['issuer'] === $summary['issuer']) {
            $registration = $data['registration'] ?? [];
            $summary += ['client_id' => $summary['mode'] === 'pre_registered' ? ($registration['client_id'] ?? '') : '',
                'method' => $registration['auth_method'] ?? $data['method'] ?? '',
                'audience' => $registration['assertion_audience'] ?? 'endpoint',
                'has_secret' => is_string($registration['client_secret'] ?? null) && $registration['client_secret'] !== ''];
        } else {
            $summary['mode'] = null;
        }

        return view('admin.targets.oauth-provider', ['target' => $target, 'candidate' => $candidate, 'review' => $review,
            'profileSummary' => $summary]);
    }

    public function discover(Request $request, Target $target): RedirectResponse
    {
        $guard = $this->configure($request, $target);
        $validated = $request->validate(['issuer' => ['nullable', 'string']]);
        try {
            $candidate = $this->oauth->discover($target, $guard, $validated['issuer'] ?? null);
            $review = bin2hex(random_bytes(20));
            if (! Cache::put($this->key($request, $target, $review), Crypt::encryptString(json_encode($candidate, JSON_THROW_ON_ERROR)),
                (int) config('bridge.oauth.flow_ttl_seconds'))) {
                throw new OutboundRequestException('oauth_review_unavailable', 'OAuth review evidence could not be stored.');
            }

            return redirect()->route('admin.targets.oauth-provider', ['target' => $target->target_id, 'review' => $review]);
        } catch (OutboundRequestException|UnsafeOutboundTarget|OutboundMcpFailure $exception) {
            return $this->failure($target, 'generic-mcp-provider-discover', $exception->reason, true);
        }
    }

    public function approve(Request $request, Target $target, AdministratorPasswordConfirmation $confirmation): RedirectResponse
    {
        $guard = $this->configure($request, $target);
        $validated = $request->validate([
            'review' => ['required', 'string', 'regex:/^[a-f0-9]{40}$/D'],
            'mode' => ['required', 'in:pre_registered,cimd,dcr'],
            'client_auth_method' => ['nullable', 'in:none,client_secret_basic,client_secret_post,private_key_jwt'],
            'client_id' => ['nullable', 'string'],
            'oauth_client_secret' => ['nullable', 'string'],
            'assertion_audience' => ['required', 'in:endpoint,issuer'],
        ]);
        $confirmation->confirm($request);
        $candidate = $this->candidate($request, $target, $validated['review']);
        if ($candidate === null) {
            return $this->failure($target, 'generic-mcp-provider-approve', 'oauth_review_unavailable', true);
        }
        try {
            $this->oauth->approve($target, $guard, $candidate, $validated['mode'], $validated['client_auth_method'] ?? null,
                $validated['client_id'] ?? null, $validated['oauth_client_secret'] ?? null, $validated['assertion_audience']);
            Cache::forget($this->key($request, $target, $validated['review']));

            return redirect()->route('admin.targets.show', ['target' => $target->target_id])
                ->with('status', __('OAuth provider configuration saved. Each authorized user can link their own account.'));
        } catch (OutboundRequestException|UnsafeOutboundTarget $exception) {
            return $this->failure($target, 'generic-mcp-provider-approve', $exception->reason, true, $validated['review']);
        }
    }

    /** @return array{User,Closure():bool,Closure():bool} */
    private function ownAccount(Request $request, Target $target): array
    {
        $actor = $request->user();
        abort_unless($actor instanceof User && in_array($target->connector_type, ['generic_mcp', 'generic_rest'], true), 403);
        $guard = $this->accountAccess($target)->guard($actor, $target);
        $context = $this->admission->capture($actor);
        $localGuard = fn (): bool => $this->admission->currentActor($context, $actor) !== null;
        abort_unless($localGuard() && (($guard() && $this->personalMode($target))
            || $this->accountOAuth($target)->hasPersonalState($target, $actor)), 403);

        return [$actor, $guard, $localGuard];
    }

    /** @return array{User,Closure():bool} */
    private function personal(Request $request, Target $target): array
    {
        $actor = $request->user();
        abort_unless($actor instanceof User, 403);
        $guard = $this->accountAccess($target)->guard($actor, $target);
        abort_unless($guard(), 403);
        abort_unless($this->personalMode($target), 404);

        return [$actor, $guard];
    }

    private function accountOAuth(Target $target): GenericMcpOAuth|GenericRestOAuth
    {
        return $target->connector_type === 'generic_rest' ? app(GenericRestOAuth::class) : $this->oauth;
    }

    private function accountAccess(Target $target): GenericMcpOAuthAccess|RestOAuthAccess
    {
        return $target->connector_type === 'generic_rest' ? app(RestOAuthAccess::class) : $this->access;
    }

    private function personalMode(Target $target): bool
    {
        return $target->connector_type === 'generic_rest'
            ? GenericRestTargetConfig::forTarget($target)?->auth_mode === 'user_oauth'
            : GenericMcpTargetConfig::forTarget($target)?->auth_mode === 'user_oauth';
    }

    /** @return Closure():bool */
    private function configure(Request $request, Target $target): Closure
    {
        Gate::authorize(GatewayPermission::TargetsConfigure->value, $target);
        $actor = $request->user();
        abort_unless($actor instanceof User, 403);
        abort_unless(GenericMcpTargetConfig::forTarget($target)?->auth_mode === 'user_oauth', 404);

        return $this->admission->targetGuard($actor, $target, [GatewayPermission::TargetsConfigure]);
    }

    /** @return array<string,mixed>|null */
    private function candidate(Request $request, Target $target, string $review): ?array
    {
        if (preg_match('/^[a-f0-9]{40}$/D', $review) !== 1) {
            return null;
        }
        $value = Cache::get($this->key($request, $target, $review));
        if (! is_string($value)) {
            return null;
        }
        try {
            $data = json_decode(Crypt::decryptString($value), true, flags: JSON_THROW_ON_ERROR);

            return is_array($data) ? $data : null;
        } catch (\Exception) {
            return null;
        }
    }

    private function key(Request $request, Target $target, string $review): string
    {
        return 'oauth-provider-review:'.hash('sha256', implode("\0", [$request->session()->getId(),
            $request->user()?->getAuthIdentifier(), $target->getKey(), $review]));
    }

    private function accountRedirect(Target $target): RedirectResponse
    {
        return redirect()->route('admin.targets.oauth-account', ['target' => $target->target_id]);
    }

    private function failure(Target $target, string $operation, string $reason, bool $provider, ?string $review = null): RedirectResponse
    {
        $reference = OperationDiagnostics::failure($operation, $reason, $target);

        return redirect()->route($provider ? 'admin.targets.oauth-provider' : 'admin.targets.oauth-account', ['target' => $target->target_id, ...($review === null ? [] : ['review' => $review])])
            ->withErrors(['target' => __('The OAuth operation could not be completed. Check the current status and diagnostic reference.')])
            ->with('diagnostic_code', $reason)->with('diagnostic_reference', $reference);
    }
}
