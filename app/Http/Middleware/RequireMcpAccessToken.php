<?php

namespace App\Http\Middleware;

use App\Application\Access\VerifiedExecutionContext;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Infrastructure\OAuth\League\Repositories\AccessTokenRepository;
use App\Infrastructure\OAuth\OAuthClientAuthDiagnostic;
use App\Infrastructure\OAuth\OAuthHttpBridge;
use App\Infrastructure\OAuth\OAuthServerManager;
use App\Models\User;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use Closure;
use Illuminate\Http\Request;
use Lcobucci\JWT\Validation\Constraint\SignedWith;
use Lcobucci\JWT\Validation\RequiredConstraintsViolated;
use Lcobucci\JWT\Validation\ValidAt;
use League\OAuth2\Server\Exception\OAuthServerException;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

final readonly class RequireMcpAccessToken
{
    public function __construct(
        private OAuthServerManager $servers,
        private OAuthHttpBridge $bridge,
        private ClientProfileRegistry $profiles,
        private AccessTokenRepository $tokens,
        private ActivityRecorder $activity,
    ) {}

    public function handle(Request $request, Closure $next): Response
    {
        if ($request->isMethod('OPTIONS')) {
            return $next($request);
        }

        if ($request->bearerToken() === null) {
            return $this->challenge(401);
        }

        $stage = 'resource_token';
        try {
            $rejection = $this->authenticate($request, $stage);
        } catch (Throwable $exception) {
            // Unexpected dependency failure is not proof of invalid consent.
            // Do not let the framework report raw token/SQL exception text.
            $request->attributes->set('gateway_error_logged', true);
            $this->activity->record(CorrelationId::current(), 'mcp-access', 'failure', null, 'mcp_auth_server_failure', [
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'admission',
                'request_not_sent' => true,
                'oauth_failure_stage' => $stage,
                'oauth_failure_reason' => 'unhandled_exception',
                'mcp_boundary' => ['http_status' => 500, 'result_kind' => 'http_rejected', 'observation' => 'http_only'],
                ...OperationDiagnostics::unexpectedExceptionContext($exception),
            ]);

            $response = $request->expectsJson()
                ? response()->json(['message' => 'Server Error'], 500)
                : response('Server Error', 500);

            return $response->header('Cache-Control', 'no-store');
        }

        return $rejection ?? $next($request);
    }

    private function authenticate(Request $request, string &$stage): ?Response
    {
        $http = $this->bridge->request($request);
        $header = $http->getHeaderLine('Authorization');
        try {
            if (preg_match('/\A(?i:Bearer) (mcp_[A-Za-z0-9_-]{43})\z/', $header, $matches)) {
                $id = hash('sha256', $matches[1]);
                $owner = $this->tokens->personalIdentity($id);
                if ($owner === null) {
                    return $this->rejected($request, 401, 'invalid_token');
                }
                // dispatchAuthorizationId verifies both stored scopes and the live grant below.
                $validated = $http->withAttribute('oauth_client_id', 'personal')
                    ->withAttribute('oauth_access_token_id', $id)
                    ->withAttribute('oauth_user_id', $owner['user'])
                    ->withAttribute('oauth_scopes', $owner['scopes']);
            } else {
                $validated = $this->servers->resourceServer()->validateAuthenticatedRequest($http);
                if ($validated->getAttribute('oauth_client_id') === 'personal') {
                    return $this->rejected($request, 401, 'invalid_token');
                }
            }
        } catch (OAuthServerException $exception) {
            $observed = $request->attributes->get(OAuthClientAuthDiagnostic::ATTRIBUTE);
            if (! is_array($observed)) {
                // League hints may quote malformed token data. Retain the
                // first known phase and exception class, never JWT contents.
                $reason = match ($exception->getHint()) {
                    'Access token could not be verified' => self::verificationReason($exception->getPrevious()),
                    'Access token has been revoked' => 'token_rejected_unclassified',
                    default => 'bearer_invalid',
                };
                OAuthClientAuthDiagnostic::remember('resource_token', $reason, $exception->getPrevious() ?? $exception);
            }

            return $this->rejected($request, 401, 'invalid_token');
        }

        $stage = 'resource_binding';
        $clientId = $validated->getAttribute('oauth_client_id');
        $userId = $validated->getAttribute('oauth_user_id');
        $scopes = $validated->getAttribute('oauth_scopes');

        if (! is_string($clientId)) {
            return $this->rejected($request, 401, 'invalid_token', 'client_id_missing_or_invalid');
        }

        // No profile metadata/JWKS fetch takes place on resource-token validation.
        $profile = $this->profiles->active($clientId);
        if ($profile === null) {
            return $this->rejected($request, 401, 'invalid_token', 'client_profile_unavailable');
        }

        if (! is_array($scopes) || ! in_array((string) config('oauth.scope'), $scopes, true)) {
            return $this->rejected($request, 403, 'insufficient_scope', 'token_or_consent_scope_mismatch');
        }

        if ((! is_string($userId) && ! is_int($userId))
            || (string) $userId === ''
            || ! ctype_digit((string) $userId)) {
            return $this->rejected($request, 401, 'invalid_token', 'token_user_invalid');
        }

        $user = User::query()->find((int) $userId);
        if (! $user instanceof User || ! $user->access_enabled || ! $user->ai_access_enabled) {
            return $this->rejected($request, 401, 'invalid_token', match (true) {
                ! $user instanceof User => 'token_user_unavailable',
                ! $user->access_enabled => 'user_access_disabled',
                default => 'user_ai_access_disabled',
            });
        }

        $tokenId = $validated->getAttribute('oauth_access_token_id');
        if (! is_string($tokenId) || $tokenId === '') {
            return $this->rejected($request, 401, 'invalid_token', 'token_id_missing');
        }
        $authorizationId = $this->tokens->dispatchAuthorizationId($tokenId, (int) $user->getKey(), $clientId, $profile['key'], $profile['generation']);
        if ($authorizationId === null || $authorizationId === '') {
            return $this->rejected($request, 401, 'invalid_token');
        }
        $request->attributes->set(VerifiedExecutionContext::REQUEST_ATTRIBUTE,
            VerifiedExecutionContext::mcp($user, $tokenId, $authorizationId, $clientId, $profile['key'], $profile['generation']));
        $request->attributes->set('oauth_client_id', $clientId);
        $request->attributes->set('oauth_client_profile_key', $profile['key']);
        $request->attributes->set('oauth_client_profile_generation', $profile['generation']);
        $request->attributes->set('oauth_user_id', (string) $user->getAuthIdentifier());
        $request->attributes->set('oauth_user', $user);
        $request->attributes->set('oauth_access_token_id', $tokenId);
        $request->attributes->set('oauth_scopes', $scopes);

        return null;
    }

    private static function verificationReason(?Throwable $cause): string
    {
        // Use the validator's typed constraints, not token claims or parsed
        // exception messages. More than one failed constraint is ambiguous.
        if ($cause instanceof RequiredConstraintsViolated && count($cause->violations()) === 1) {
            $constraint = $cause->violations()[0]->constraint;
            if ($constraint !== null && is_a($constraint, ValidAt::class, true)) {
                return 'bearer_time_invalid';
            }
            if ($constraint === SignedWith::class) {
                return 'bearer_signature_invalid';
            }
        }

        return 'bearer_verification_failed';
    }

    private function rejected(Request $request, int $status, string $error, ?string $reason = null): Response
    {
        if ($reason !== null) {
            OAuthClientAuthDiagnostic::remember('resource_binding', $reason);
        }
        $observed = $request->attributes->get(OAuthClientAuthDiagnostic::ATTRIBUTE);
        $this->activity->recordRoutine(CorrelationId::current(), 'mcp-access', 'failure', 'mcp_auth_rejected', [
            ...(is_array($observed) ? $observed : [
                'oauth_failure_stage' => 'resource_binding',
                'oauth_failure_reason' => 'token_rejected_unclassified',
            ]),
            'failure_origin' => 'gateway_admission',
            'failure_stage' => 'admission',
            'request_not_sent' => true,
            'mcp_boundary' => ['http_status' => $status, 'result_kind' => 'http_rejected', 'observation' => 'http_only'],
        ]);

        return $this->challenge($status, $error);
    }

    private function challenge(int $status, ?string $error = null): Response
    {
        $metadata = rtrim((string) config('oauth.issuer'), '/').'/.well-known/oauth-protected-resource/mcp';
        $parts = [
            'Bearer resource_metadata="'.$metadata.'"',
            'scope="'.(string) config('oauth.scope').'"',
        ];
        if ($error !== null) {
            $parts[] = 'error="'.$error.'"';
        }

        return response('', $status)
            ->header('WWW-Authenticate', implode(', ', $parts))
            ->header('Cache-Control', 'no-store');
    }
}
