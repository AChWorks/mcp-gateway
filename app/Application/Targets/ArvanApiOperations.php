<?php

namespace App\Application\Targets;

use App\Application\Access\AccessControl;
use App\Application\Access\OperationAdmission;
use App\Application\Access\VerifiedExecutionContext;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetConfig;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetVault;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Http\Api\ApiCredentialEcho;
use App\Infrastructure\Http\Api\ApiHttpBudgets;
use App\Infrastructure\Http\Api\ApiHttpTransport;
use App\Infrastructure\Http\Api\ApiResponseProjection;
use App\Infrastructure\Http\Api\OpenApiJsonParseFailure;
use App\Infrastructure\Http\Api\OpenApiOperationCatalog;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpClient;
use App\Models\User;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use Closure;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/**
 * Shared application-level Target operations, independent of MCP transport.
 * A later Admin action can invoke the SAME service without a self-MCP call.
 * A new API path doesn't need a Gateway tool, code registration or version.
 */
final readonly class ArvanApiOperations
{
    public function __construct(
        private AccessControl $access,
        private OperationAdmission $admission,
        private ActivityRecorder $activity,
        private SafeHttpClient $http,
        private ApiHttpTransport $transport,
        private ApiHttpBudgets $budgets,
        private ApiResponseProjection $projection,
        private OpenApiOperationCatalog $catalog,
        private ArvanApiTargetVault $vault,
        private ConnectionRelayRoutes $relays,
    ) {}

    /** @return array<string, mixed> */
    public function catalog(
        User $user, string $targetId, int $offset = 0, int $limit = 20, ?string $search = null,
        bool $summaryOnly = false, ?string $exactMethod = null, ?string $exactPath = null, ?Closure $discoveryGuard = null, ?Closure $summaryFilter = null,
    ): array {
        $operation = 'arvan-api-catalog';
        $context = $this->admission->capture($user);
        $target = $this->target($user, $targetId, GatewayPermission::ArvanApiInspect);
        if (! $target instanceof Target) {
            return $this->failed($operation, null, 'target_not_found');
        }
        if (($reason = $this->blockedReason($context, $user, $target, GatewayPermission::ArvanApiInspect)) !== null) {
            return $this->failed($operation, $target, $reason);
        }
        if ($offset < 0 || $limit < 1 || $limit > 100) {
            return $this->failed($operation, $target, 'invalid_input');
        }
        $config = $this->config($target);
        if ($config?->spec_url === null) {
            return $this->failed($operation, $target, 'catalog_unavailable', [
                'source_error_code' => 'openapi_spec_url_missing',
                'source_error_message' => 'Target has no configured OpenAPI description URL.',
                'failure_origin' => 'gateway_admission', 'failure_stage' => 'admission',
                'request_not_sent' => true, 'retry_safe' => true,
            ]);
        }

        try {
            // Public documentation retrieval never receives the API key.
            $relay = $this->relays->httpRouteForTarget($target);
            $budget = $this->budgets->arvanDocument($config->openapi_timeout_seconds);
            $response = $this->http->forWebEndpoint($config->spec_url, $config->spec_verify_tls)->getApiDocument($config->spec_url, relay: $relay,
                beforeDispatch: $this->guard($context, $user, $target, GatewayPermission::ArvanApiInspect, $config, $relay, discoveryGuard: $discoveryGuard),
                requestBudget: $budget);
            if ($response->status < 200 || $response->status >= 300) {
                return $this->failed($operation, $target, 'catalog_unavailable', [
                    'openapi_timeout_seconds' => $budget->requestSeconds, 'request_not_sent' => false,
                    'http_status' => $response->status, 'failure_origin' => 'downstream_http',
                    'failure_stage' => 'remote_http',
                ]);
            }
            $parsed = $this->catalog->parse($response->body);
            $representation = $this->catalog->describe($response->body, $parsed);
            $result = $this->catalog->page($representation->value, $offset, $limit, $search, $summaryOnly, $exactMethod, $exactPath, $summaryFilter, withProjection: true);
            if ($representation->evidence !== []) {
                $result['document_representation'] = ['root' => $representation->evidence];
            }
        } catch (OutboundRequestException $exception) {
            $code = in_array($exception->reason, ['forbidden', 'target_paused', 'target_changed', 'response_too_large', 'network_failure', 'tls_failure', 'unsafe_redirect', 'unsafe_target'], true)
                ? $exception->reason : 'catalog_unavailable';

            return $this->failed($operation, $target, $code, [
                'failure_stage' => 'operation',
                ...$exception->details,
                'request_not_sent' => $exception->preDispatch,
                'exception_class' => $exception::class,
                'source_error_message' => $exception->getMessage(),
            ]);
        } catch (OpenApiJsonParseFailure $exception) {
            return $this->failed($operation, $target, 'catalog_unavailable', [
                'representation_failure' => $exception->evidence(remote: true),
                'request_not_sent' => false,
            ]);
        } catch (InvalidArgumentException $exception) {
            return $this->failed($operation, $target, 'catalog_unavailable', [
                'failure_stage' => 'operation',
                'exception_class' => $exception::class,
                'source_error_message' => $exception->getMessage(),
            ]);
        }

        $this->activity->record(CorrelationId::current(), $operation, 'success', $target);

        return ['ok' => true, 'target_id' => $target->target_id,
            'base_url' => $config->base_url,
            'operations' => $result['operations'],
            'total' => $result['total'],
            'next_offset' => $result['next_offset'],
            'catalog_projection' => $result['catalog_projection'], 'definition_projections' => $result['definition_projections'],
            ...array_intersect_key($result, ['document_representation' => true]),
            'note' => 'Catalog is untrusted descriptive data, not a new authorization grant. Explicit method/path permission is checked at dispatch.',
        ];
    }

    /**
     * A registered API root can execute new compatible endpoints even when
     * an OpenAPI catalog is absent/stale. Never take an absolute URL or secret
     * from the client. Caller-selected methods are classified by effect.
     *
     * @param  array<string, mixed>  $query
     * @param  array<string, mixed>  $formFields
     * @param  list<array<string,mixed>>  $formFiles
     * @return array<string, mixed>
     */
    public function execute(
        User $user, string $targetId, string $method, string $path,
        array $query = [], ?string $bodyJson = null,
        ?string $bodyText = null, ?string $contentType = null,
        array $formFields = [], array $formFiles = [], ?string $accept = null,
    ): array {
        $operation = 'arvan-api-request';
        $context = $this->admission->capture($user);
        $method = strtoupper(trim($method));
        $permission = match ($method) {
            'GET', 'HEAD', 'OPTIONS' => GatewayPermission::ArvanApiRead,
            'POST', 'PUT', 'PATCH' => GatewayPermission::ArvanApiWrite,
            'DELETE' => GatewayPermission::ArvanApiDestructive,
            default => GatewayPermission::ArvanApiUnclassified,
        };
        $target = $this->target($user, $targetId, $permission);
        if (! $target instanceof Target) {
            return $this->failed($operation, null, 'target_not_found');
        }
        if (($reason = $this->blockedReason($context, $user, $target, $permission)) !== null) {
            return $this->failed($operation, $target, $reason);
        }
        if (! preg_match('/^[A-Z][A-Z0-9-]*$/D', $method)
            || in_array($method, ['CONNECT', 'TRACE'], true)
            || $path === ''
            || ($bodyJson !== null && ! json_validate($bodyJson))) {
            return $this->failed($operation, $target, 'invalid_input');
        }

        $config = $this->config($target);
        $credential = $this->credential($target);
        if (! $config instanceof ArvanApiTargetConfig || ! $credential instanceof TargetCredential) {
            return $this->failed($operation, $target, 'credential_unavailable');
        }
        try {
            $key = $this->vault->open($target, $config, $credential);
        } catch (RuntimeException) {
            return $this->failed($operation, $target, 'credential_unavailable');
        }

        // Use a stable, correlatable HTTP identity for all dispatched
        // outcomes. Never copy query, JSON body, key or raw client headers
        // into Activity. The path is selectively redacted before persistence.
        $identity = ApiCredentialEcho::apiIdentity($method, $path, $key);

        try {
            $relay = $this->relays->httpRouteForTarget($target);
            $response = $this->transport->forWebEndpoint($config->base_url, $config->verify_tls)->request(
                $config->base_url, $method, $path, $query, $bodyJson,
                ['Authorization' => 'Apikey '.$key, 'Accept' => 'application/json'],
                $bodyText, $contentType, $formFields, $formFiles, $accept,
                relay: $relay, beforeDispatch: $this->guard($context, $user, $target, $permission, $config, $relay, $credential),
            );
        } catch (OutboundRequestException $exception) {
            $unknown = $permission !== GatewayPermission::ArvanApiRead && ! $exception->preDispatch;

            return $this->failed($operation, $target, $unknown ? 'outcome_unknown' : $exception->reason, [
                'failure_origin' => $exception->preDispatch ? 'gateway_admission' : 'gateway_transport',
                ...$exception->details,
                'request_not_sent' => $exception->preDispatch,
                'effect_unconfirmed' => $unknown,
                'retry_safe' => $exception->preDispatch,
                'api_operation' => $identity,
            ], $unknown);
        } catch (Throwable $exception) {
            return $this->failed($operation, $target, 'outcome_unknown', [
                'exception_class' => $exception::class,
                'failure_origin' => 'unknown',
                'effect_unconfirmed' => true,
                'retry_safe' => false,
                'api_operation' => $identity,
            ], true);
        }

        $status = $response->status;
        $requestId = $response->header('X-Request-ID');
        if ($requestId !== null) {
            // Provider response headers are untrusted, too. Do not echo a
            // credential (or embedded control chars) as a diagnostic ID.
            $requestId = preg_replace('/[\x00-\x1f\x7f]/', '', $requestId) ?? '';
            $requestId = mb_strcut(ApiCredentialEcho::redactCredentialEcho($requestId, $key), 0, 256, 'UTF-8');
        }
        if ($status < 200 || $status >= 300) {
            // The retained diagnostic excerpt is separate from a successful
            // response body. Never persist a credential-equivalent echo.
            $body = ApiCredentialEcho::redactCredentialEcho($response->body, $key);
            $unknown = $permission !== GatewayPermission::ArvanApiRead;

            return $this->failed($operation, $target, $unknown ? 'outcome_unknown' : 'upstream_http_error', [
                'failure_origin' => 'downstream_http', 'failure_stage' => 'remote_http',
                'http_status' => $status,
                'api_operation' => [...$identity, 'provider_request_id' => $requestId],
                'source_error_details' => [
                    'provider_request_id' => $requestId,
                    'response_excerpt' => mb_substr($body, 0, 4096),
                    'response_truncated' => mb_strlen($body) > 4096,
                ],
                'effect_unconfirmed' => $unknown, 'retry_safe' => false,
            ], $unknown);
        }
        $this->activity->record(CorrelationId::current(), $operation, 'success', $target, null, [
            'http_status' => $status,
            'api_operation' => [...$identity, 'provider_request_id' => $requestId],
        ]);

        // Preserve the known provider outcome even if its representation
        // cannot be projected; never suggest replaying a completed write.
        try {
            $body = $this->projection->projectBody($response, [$key], retainPartialBody: false);
        } catch (Throwable) {
            $body = ['media_type' => null, 'data_format' => 'unavailable', 'data' => null,
                'projection' => ['complete' => false]];
        }

        return ['ok' => true, 'target_id' => $target->target_id,
            'http_status' => $status, 'upstream_request_id' => $requestId, ...$body,
        ];
    }

    private function target(User $user, string $targetId, GatewayPermission $permission): ?Target
    {
        if (preg_match('/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/D', $targetId) !== 1) {
            return null;
        }

        return $this->access->scopeTargets(Target::query(), $user, $permission)
            ->where('connector_type', 'arvancloud')->where('target_id', $targetId)->first();
    }

    private function blockedReason(VerifiedExecutionContext $context, User $user, Target $target, GatewayPermission $permission): ?string
    {
        if (! $this->admission->allows($context, $user, $target, $permission)) {
            return 'forbidden';
        }

        return TargetOperationGate::isPaused($target) ? 'target_paused' : null;
    }

    /** @return Closure():void */
    private function guard(VerifiedExecutionContext $context, User $user, Target $target,
        GatewayPermission $permission, ArvanApiTargetConfig $config, ?LocalSocks5Route $relay,
        ?TargetCredential $credential = null, ?Closure $discoveryGuard = null): Closure
    {
        return function () use ($context, $user, $target, $permission, $config, $relay, $credential, $discoveryGuard): void {
            if ($discoveryGuard !== null && ! $discoveryGuard()) {
                throw new OutboundRequestException('forbidden', 'Discovery scope changed before dispatch.', [], true);
            }
            $fresh = Target::query()->find($target->getKey());
            $currentConfig = $this->config($target);
            if (! $fresh instanceof Target || $fresh->connector_type !== 'arvancloud'
                || ! $currentConfig instanceof ArvanApiTargetConfig
                || $currentConfig->getKey() !== $config->getKey()
                || $currentConfig->verify_tls !== $config->verify_tls || $currentConfig->spec_verify_tls !== $config->spec_verify_tls
                || $currentConfig->base_url !== $config->base_url
                || ($credential === null && ($currentConfig->spec_url !== $config->spec_url
                    || $currentConfig->openapi_timeout_seconds !== $config->openapi_timeout_seconds))) {
                throw new OutboundRequestException('target_changed', 'ArvanCloud Target configuration changed before dispatch.', [], true);
            }
            $reason = $this->blockedReason($context, $user, $fresh, $permission);
            if ($reason !== null) {
                throw new OutboundRequestException($reason, 'ArvanCloud operation authority changed before dispatch.', [], true);
            }
            if ($credential !== null) {
                $current = $this->credential($fresh);
                if (! $current instanceof TargetCredential
                    || ! hash_equals($credential->dispatchFingerprint(), $current->dispatchFingerprint())) {
                    throw new OutboundRequestException('target_changed', 'ArvanCloud credential changed before dispatch.', [], true);
                }
            }
            $this->relays->httpRouteAtEpoch((string) $target->getKey(), (int) $target->transport_revision, $relay, true);
        };
    }

    private function config(Target $target): ?ArvanApiTargetConfig
    {
        return ArvanApiTargetConfig::query()->where('target_record_id', $target->getKey())->first();
    }

    private function credential(Target $target): ?TargetCredential
    {
        return TargetCredential::query()->targetOwned()->where('target_record_id', $target->getKey())
            ->where('connector_type', 'arvancloud')
            ->where('purpose', ArvanApiTargetVault::PURPOSE)->first();
    }

    /** @param array<string,mixed> $details
     * @return array<string,mixed>
     */
    private function failed(string $operation, ?Target $target, string $code, array $details = [], bool $unknown = false): array
    {
        $reference = CorrelationId::current();
        $this->activity->record($reference, $operation, $unknown ? 'unknown' : 'failure', $target, $code, $details);

        $evidence = OperationDiagnostics::publicFailureEvidence($details);

        return ['ok' => false, 'error' => [
            'code' => $code,
            ...($evidence === [] ? [] : ['diagnostics' => $evidence]),
            'message' => $unknown
                ? 'ArvanCloud may have applied the change; inspect the remote state before retrying.'
                : 'ArvanCloud API operation could not complete.',
            'next_step' => ($code === 'catalog_unavailable' && ($details['source_error_code'] ?? null) === 'openapi_spec_url_missing')
                ? 'Configure an optional OpenAPI description URL in this Target settings, or call arvan-api-request with an explicit approved relative path.'
                : OperationDiagnostics::nextStep($code, $details, $operation),
            'diagnostic_reference' => $reference,
        ]];
    }
}
