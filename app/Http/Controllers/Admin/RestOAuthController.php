<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\AdministratorPasswordConfirmation;
use App\Application\Access\OperationAdmission;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Http\Controllers\Controller;
use App\Infrastructure\Connectors\GenericRest\GenericRestOAuth;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Infrastructure\OAuth\OAuthScopeSet;
use App\Models\User;
use App\Support\OperationDiagnostics;
use Closure;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\Gate;
use Illuminate\View\View;

final class RestOAuthController extends Controller
{
    public function __construct(private readonly GenericRestOAuth $oauth, private readonly OperationAdmission $admission) {}

    public function provider(Request $request, Target $target): View
    {
        $this->guard($request, $target);
        $config = GenericRestTargetConfig::forTarget($target);
        $profile = DownstreamOAuthProfile::forTarget($target);
        $data = $profile->encrypted_profile ?? [];
        $review = $request->query('review');
        $candidate = is_string($review) ? $this->candidate($request, $target, $review) : null;
        $provider = $candidate['metadata'] ?? $data['provider'] ?? [];
        $issuer = $provider['issuer'] ?? '';
        $key = $issuer !== '' ? DownstreamOAuthClientDocument::callbackKey((string) $target->getKey(), $issuer) : null;
        $summary = [
            'ready' => $profile !== null && $profile->matches($target, $config->binding_id) && ($data['mode'] ?? null) === $config->auth_mode,
            'issuer' => $issuer, 'client_id' => $data['registration']['client_id'] ?? '',
            'auth_method' => $data['registration']['auth_method'] ?? 'client_secret_basic',
            'assertion_audience' => $data['registration']['assertion_audience'] ?? 'endpoint',
            'scopes' => implode(' ', $data['scopes'] ?? []), 'resource_indicator' => $data['resource_indicator'] ?? '',
            'has_secret' => isset($data['registration']['client_secret']),
            'callback' => $key === null ? null : DownstreamOAuthClientDocument::redirectUri($key),
            'issuer_response' => $provider['authorization_response_iss_parameter_supported'] ?? false,
            'metadata_review' => $candidate !== null,
        ];
        foreach (['authorization_endpoint', 'token_endpoint', 'revocation_endpoint'] as $field) {
            $url = $provider[$field] ?? '';
            // Query values can be provider-specific opaque material.
            $summary[$field] = is_string($url) ? explode('?', $url, 2)[0].(str_contains($url, '?') ? '?…' : '') : '';
            $summary[$field.'_draft'] = is_string($url) && ! str_contains($url, '?') ? $url : '';
        }

        return view('admin.targets.rest-oauth-provider', ['target' => $target, 'mode' => $config->auth_mode,
            'summary' => $summary, 'review' => $candidate === null ? null : $review, 'revision' => $this->oauth->revision($target)]);
    }

    public function discover(Request $request, Target $target): RedirectResponse
    {
        $guard = $this->guard($request, $target);
        $input = $request->validate(['issuer' => ['required', 'string']]);
        try {
            $revision = $this->oauth->revision($target);
            $metadata = $this->oauth->discover($target, $guard, $input['issuer']);
            $review = bin2hex(random_bytes(20));
            Cache::put($this->key($request, $target, $review), Crypt::encryptString(json_encode([
                'metadata' => $metadata, 'revision' => $revision,
            ], JSON_THROW_ON_ERROR)), (int) config('bridge.oauth.flow_ttl_seconds'));

            return redirect()->route('admin.targets.rest-oauth-provider', ['target' => $target->target_id, 'review' => $review]);
        } catch (OutboundRequestException|UnsafeOutboundTarget $e) {
            return $this->failure($target, 'rest-provider-discover', $e->reason);
        }
    }

    public function approve(Request $request, Target $target, AdministratorPasswordConfirmation $confirmation): RedirectResponse
    {
        $guard = $this->guard($request, $target);
        $input = $request->validate([
            'revision' => ['required', 'string', 'size:64'], 'review' => ['nullable', 'string', 'regex:/^[a-f0-9]{40}$/D'],
            'issuer' => ['required', 'string'], 'authorization_endpoint' => ['nullable', 'string'],
            'token_endpoint' => ['nullable', 'string'], 'revocation_endpoint' => ['nullable', 'string'],
            'client_id' => ['required', 'string'], 'client_auth_method' => ['required', 'in:none,client_secret_basic,client_secret_post,private_key_jwt'],
            'oauth_client_secret' => ['nullable', 'string'], 'scopes' => ['nullable', 'string'],
            'resource_indicator' => ['nullable', 'string'], 'assertion_audience' => ['required', 'in:endpoint,issuer'],
            'issuer_response' => ['nullable', 'in:yes'],
        ]);
        $confirmation->confirm($request);
        try {
            $config = GenericRestTargetConfig::forTarget($target);
            $candidate = isset($input['review']) ? $this->candidate($request, $target, $input['review']) : null;
            if (isset($input['review']) && ($candidate === null || $candidate['revision'] !== $input['revision'])) {
                throw new OutboundRequestException('oauth_review_unavailable', 'Discover and review the provider again.', [], true);
            }
            if ($candidate !== null) {
                $metadata = $candidate['metadata'];
            } else {
                // Manual registration is an explicit operator assertion of
                // provider protocol support, not discovery evidence.
                $metadata = [
                    'issuer' => $input['issuer'], 'token_endpoint' => $input['token_endpoint'] ?? '',
                    'token_endpoint_auth_methods_supported' => [$input['client_auth_method']],
                    'token_endpoint_auth_signing_alg_values_supported' => ['RS256'],
                    'grant_types_supported' => $config->auth_mode === 'user_oauth' ? ['authorization_code'] : ['client_credentials'],
                ];
                if ($config->auth_mode === 'user_oauth') {
                    $metadata += ['authorization_endpoint' => $input['authorization_endpoint'] ?? '',
                        'code_challenge_methods_supported' => ['S256'], 'response_types_supported' => ['code'],
                        'authorization_response_iss_parameter_supported' => ($input['issuer_response'] ?? null) === 'yes'];
                    if (isset($input['revocation_endpoint'])) {
                        $metadata['revocation_endpoint'] = $input['revocation_endpoint'];
                        $metadata['revocation_endpoint_auth_methods_supported'] = [$input['client_auth_method']];
                        $metadata['revocation_endpoint_auth_signing_alg_values_supported'] = ['RS256'];
                    }
                }
            }
            $this->oauth->configure($target, $guard, $input['revision'], $input['issuer'], $metadata,
                $input['client_id'], $input['client_auth_method'], $input['oauth_client_secret'] ?? null,
                OAuthScopeSet::fromString($input['scopes'] ?? ''), $input['resource_indicator'] ?? null, $input['assertion_audience']);
            if (isset($input['review'])) {
                Cache::forget($this->key($request, $target, $input['review']));
            }

            return redirect()->route('admin.targets.show', ['target' => $target->target_id])
                ->with('status', __('OAuth provider settings saved. This is not an API connection test.'));
        } catch (OutboundRequestException|UnsafeOutboundTarget $e) {
            return $this->failure($target, 'rest-provider-configure', $e->reason, $input['review'] ?? null);
        }
    }

    /** @return Closure():bool */
    private function guard(Request $request, Target $target): Closure
    {
        Gate::authorize(GatewayPermission::TargetsConfigure->value, $target);
        $user = $request->user();
        abort_unless($user instanceof User && $target->connector_type === GenericRestTargetConfig::TYPE, 403);
        $config = GenericRestTargetConfig::forTarget($target);
        abort_unless($config !== null && GenericRestOAuth::isOAuth($config->auth_mode), 404);

        return $this->admission->targetGuard($user, $target, [GatewayPermission::TargetsConfigure]);
    }

    /** @return array<string,mixed>|null */
    private function candidate(Request $request, Target $target, string $review): ?array
    {
        if (preg_match('/^[a-f0-9]{40}$/D', $review) !== 1) {
            return null;
        }
        $cipher = Cache::get($this->key($request, $target, $review));
        if (! is_string($cipher)) {
            return null;
        }
        try {
            $candidate = json_decode(Crypt::decryptString($cipher), true, flags: JSON_THROW_ON_ERROR);

            return is_array($candidate) && ($candidate['revision'] ?? null) === $this->oauth->revision($target) ? $candidate : null;
        } catch (\Exception) {
            return null;
        }
    }

    private function key(Request $request, Target $target, string $review): string
    {
        return 'rest-oauth-review:'.hash('sha256', implode("\0", [$request->session()->getId(), $request->user()?->getAuthIdentifier(), $target->getKey(), $review]));
    }

    private function failure(Target $target, string $operation, string $reason, ?string $review = null): RedirectResponse
    {
        $reference = OperationDiagnostics::failure($operation, $reason, $target);

        return redirect()->route('admin.targets.rest-oauth-provider', ['target' => $target->target_id, ...($review === null ? [] : ['review' => $review])])
            ->withErrors(['target' => __('OAuth provider setup could not complete. Review the settings and diagnostic reference.')])
            ->with('diagnostic_code', $reason)->with('diagnostic_reference', $reference);
    }
}
