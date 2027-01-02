<?php

namespace App\Application\Targets;

use App\Application\Access\AccessControl;
use App\Application\Access\OperationAdmission;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\GenericRest\GenericRestOAuth;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetVault;
use App\Infrastructure\Connectors\GenericRest\RestCatalogSource;
use App\Infrastructure\Connectors\GenericRest\RestTargetAuthority;
use App\Infrastructure\Http\Api\ApiCredentialEcho;
use App\Infrastructure\Http\Api\ApiHttpTransport;
use App\Infrastructure\Http\Api\ApiOperationParameters;
use App\Infrastructure\Http\Api\ApiParameterSerializer;
use App\Infrastructure\Http\Api\ApiResponseProjection;
use App\Infrastructure\Http\Api\ApiWireParameters;
use App\Infrastructure\Http\Api\OpenApiDocumentReferences;
use App\Infrastructure\Http\Api\OpenApiOperationCatalog;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Models\User;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use Closure;
use InvalidArgumentException;
use RuntimeException;
use Throwable;

/** One registered REST Target; no catalog, URL or client header can grant authority. */
final readonly class RestApiOperations
{
    public function __construct(
        private AccessControl $access,
        private OperationAdmission $admission,
        private ActivityRecorder $activity,
        private RestTargetAuthority $authority,
        private GenericRestTargetVault $vault,
        private GenericRestOAuth $oauth,
        private RestCatalogSource $catalogSource,
        private ApiHttpTransport $transport,
        private OpenApiOperationCatalog $catalog,
        private ApiParameterSerializer $serializer,
        private ApiOperationParameters $operationParameters,
        private ApiResponseProjection $projection,
    ) {}

    /** @return array<string,mixed> */
    public function catalog(User $user, string $targetId, int $offset = 0, int $limit = 20,
        bool $summaryOnly = false, ?string $exactMethod = null, ?string $exactPath = null,
        ?Closure $discoveryGuard = null, ?Closure $summaryFilter = null, bool $descriptive = true): array
    {
        $operation = 'rest-api-catalog';
        $permission = GatewayPermission::RestApiInspect;
        $target = $this->target($user, $targetId, $permission);
        if ($target === null) {
            return $this->failed($operation, null, 'target_not_found');
        }
        $authorize = $this->admission->targetGuard($user, $target, [$permission]);
        if (! $authorize()) {
            return $this->failed($operation, $target, 'forbidden');
        }
        if (TargetOperationGate::isPaused($target)) {
            return $this->failed($operation, $target, 'target_paused');
        }

        try {
            $config = $this->authority->configuration($target);
            $route = $this->authority->route($target);
            $guard = $this->authority->guard($target, $config, $route,
                $this->combinedGuard($authorize, $discoveryGuard), checkCatalog: true);
            if ($config->spec_url === null && $config->spec_document === null) {
                return $this->failed($operation, $target, 'catalog_unavailable', [
                    'source_error_code' => 'openapi_spec_missing', 'request_not_sent' => true,
                ]);
            }
            $secrets = [];
            $credential = GenericRestTargetConfig::credential($target);
            $apiAuthentication = null;
            $observeApiResponse = null;
            if ($config->usesApiDocumentAuth()) {
                // Use the current owner and exact credential/grant fence, not
                // a copy of the value. Public/separate catalogs remain independent.
                $guard = $this->authority->guard($target, $config, $route,
                    $this->combinedGuard($authorize, $discoveryGuard), $credential,
                    checkCredential: true, checkCatalog: true);
                $guard();
                if (GenericRestOAuth::isOAuth($config->auth_mode)) {
                    $oauth = $this->oauth->prepare($target, $config, $user, $this->combinedGuard($authorize, $discoveryGuard));
                    $apiAuthentication = $oauth->auth;
                    $observeApiResponse = $oauth->observe;
                    $secrets = $oauth->additionalSecrets;
                    $baseGuard = $guard;
                    $guard = static function () use ($baseGuard, $oauth): void {
                        $baseGuard();
                        ($oauth->guard)();
                    };
                } else {
                    $apiAuthentication = $this->vault->open($target, $config, $credential);
                }
            } elseif ($credential !== null) {
                try {
                    $secrets = $this->vault->open($target, $config, $credential)->secrets();
                } catch (RuntimeException) {
                    // Catalog admission is independent of API authentication.
                }
            }
            $references = $this->catalogSource->open($config, $route, $guard, $secrets, $apiAuthentication, $observeApiResponse, $descriptive);
            $page = $this->catalog->page($references->root(), $offset, $limit, summaryOnly: $summaryOnly, exactMethod: $exactMethod,
                exactPath: $exactPath, summaryFilter: $summaryFilter, withProjection: true, includeWireMetadata: true, references: $references);
            $guard();
            // Partial catalog coverage is usable, but retain the first
            // representation failure for the host operator independently
            // from the public projection and successful catalog Activity.
            $inspection = $references->referenceEvidence(operatorLog: true)['reference_inspection']['first_failure'] ?? null;
            if (is_array($inspection)) {
                $page['reference_inspection']['diagnostic_reference'] = OperationDiagnostics::failure(
                    $operation, 'catalog_projection_incomplete', $target, ['representation_failure' => $inspection],
                );
            }
        } catch (OutboundRequestException $exception) {
            return $this->failed($operation, $target, $exception->reason, [
                ...$exception->details, 'request_not_sent' => $exception->preDispatch,
            ]);
        } catch (UnsafeOutboundTarget|InvalidArgumentException|RuntimeException) {
            return $this->failed($operation, $target, 'catalog_unavailable');
        }
        $this->activity->record(CorrelationId::current(), $operation, 'success', $target);

        return ['ok' => true, 'target_id' => $targetId, ...$page];
    }

    /**
     * @param  array<string,mixed>  $arguments
     * @return array<string,mixed>
     */
    public function execute(User $user, string $targetId, string $method, string $path, array $arguments = []): array
    {
        return $this->executeRequest($user, $targetId, $method, $path, $arguments);
    }

    /** Verify only the currently saved GET probe using the actor's own OAuth account.
     * @param  Closure():bool  $accountGuard
     * @return array<string,mixed>
     */
    public function verifyPersonalProbe(User $user, string $targetId, Closure $accountGuard): array
    {
        return $this->executeRequest($user, $targetId, 'GET', '', [], true, $accountGuard);
    }

    /** @param array<string,mixed> $arguments
     * @param  (Closure():bool)|null  $accountGuard
     * @return array<string,mixed>
     */
    private function executeRequest(User $user, string $targetId, string $method, string $path, array $arguments, bool $registeredProbe = false, ?Closure $accountGuard = null): array
    {
        $operation = 'rest-api-request';
        $method = strtoupper(trim($method));
        $permission = match ($method) {
            'GET', 'HEAD', 'OPTIONS' => GatewayPermission::RestApiRead,
            'POST', 'PUT', 'PATCH' => GatewayPermission::RestApiWrite,
            'DELETE' => GatewayPermission::RestApiDestructive,
            default => GatewayPermission::RestApiUnclassified,
        };
        $target = $this->target($user, $targetId, $permission);
        if ($target === null) {
            return $this->failed($operation, null, 'target_not_found');
        }
        $authorize = $this->combinedGuard($this->admission->targetGuard($user, $target, [$permission]), $accountGuard);
        if (! $authorize()) {
            return $this->failed($operation, $target, 'forbidden');
        }
        if (TargetOperationGate::isPaused($target)) {
            return $this->failed($operation, $target, 'target_paused');
        }
        $read = $permission === GatewayPermission::RestApiRead;
        $dispatched = false;
        $identity = ['method' => $method, 'path_sha256' => hash('sha256', $path)];
        try {
            $config = $this->authority->configuration($target);
            if ($registeredProbe) {
                if ($config->auth_mode !== 'user_oauth') {
                    throw new OutboundRequestException('target_changed', 'The registered personal OAuth mode changed.', [], true);
                }
                if ($config->probe_path === null) {
                    throw new OutboundRequestException('probe_unconfigured', 'Configure an optional known read-only GET path.', [], true);
                }
                $path = $config->probe_path;
                ApiHttpTransport::assertRegisteredProbeUri($path);
            }
            $credential = GenericRestTargetConfig::credential($target);
            $route = $this->authority->route($target);

            $query = $this->serializer->directQuery((array) ($arguments['query'] ?? []))
                ->append(ApiWireParameters::fromPairs((array) ($arguments['query_pairs'] ?? [])));
            $headers = (array) ($arguments['headers'] ?? []);
            $cookies = (array) ($arguments['cookies'] ?? []);
            $specAssisted = array_key_exists('parameters', $arguments) && $arguments['parameters'] !== null;
            if ($specAssisted) {
                $result = $this->catalog($user, $targetId, limit: 1, exactMethod: $method, exactPath: $path, descriptive: false);
                if (($result['ok'] ?? false) !== true || ($result['total'] ?? 0) !== 1
                    || ($result['definition_projections'][0]['complete'] ?? false) !== true) {
                    $failure = $this->failed($operation, $target, 'operation_definition_unavailable', [
                        'request_not_sent' => true, 'api_operation' => $identity,
                    ]);
                    // Catalog I/O and the requested API operation have separate
                    // dispatch outcomes. Keep the evidence in its own scope.
                    $failure['error']['api_request_not_sent'] = true;
                    $evidence = [];
                    if (($result['ok'] ?? false) === true) {
                        $evidence = [...array_intersect_key($result, ['catalog_projection' => true]), ...OpenApiDocumentReferences::projectedEvidence($result)];
                        if (($result['total'] ?? 0) === 1 && isset($result['definition_projections'][0])) {
                            $evidence['definition_projection'] = $result['definition_projections'][0];
                        }
                        $capacityReason = $result['reference_capacity']['first_failure']['reason'] ?? null;
                    } else {
                        $catalogError = $result['error'];
                        $capacityReason = $catalogError['code'] ?? null;
                        $diagnostics = OperationDiagnostics::publicFailureEvidence((array) ($catalogError['diagnostics'] ?? []));
                        if ($diagnostics !== [] && (isset($diagnostics['representation_failure'])
                            || isset($diagnostics['openapi_timeout_seconds']) || in_array($capacityReason, ['response_too_large', 'document_graph_budget_exhausted'], true))) {
                            $evidence = ['catalog_error_code' => $capacityReason, 'diagnostics' => $diagnostics];
                        }
                    }
                    if ($evidence !== []) {
                        $failure['error']['definition_evidence'] = $evidence;
                        if (in_array($capacityReason, ['response_too_large', 'document_graph_budget_exhausted'], true)) {
                            $failure['error']['next_step'] = OperationDiagnostics::nextStep($capacityReason, [], 'rest-api-catalog');
                        }
                    }

                    return $failure;
                }
                $params = $this->operationParameters->assemble($result['operations'][0], (array) $arguments['parameters']);
                $path = $params['path'];
                $query = $query->append($params['query']);
                $headers = $this->mergeHeaders($headers, $params['headers']);
                $cookies = [...$cookies, ...$params['cookies']];
            }
            if (is_string($arguments['accept'] ?? null)) {
                $headers = $this->mergeHeaders($headers, ['Accept' => $arguments['accept']]);
            }
            $oauth = GenericRestOAuth::isOAuth($config->auth_mode) ? $this->oauth->prepare($target, $config, $user, $authorize) : null;
            $auth = $oauth->auth ?? $this->vault->open($target, $config, $credential);
            $wire = $auth->apply($query, $headers, $cookies);
            $secrets = [...$auth->secrets(), ...($oauth->additionalSecrets ?? [])];
            $identity = ['method' => $method, 'path_sha256' => hash('sha256', $path)];
            $pathProjection = ApiCredentialEcho::project($path, $secrets);
            if ($pathProjection['complete'] && (! $registeredProbe || ! str_contains($path, '?'))) {
                $identity['relative_path'] = $path;
            }
            $forms = (array) ($arguments['form_fields'] ?? []);
            $files = (array) ($arguments['form_files'] ?? []);
            $formPairs = $arguments['form_pairs'] ?? null;
            $serializedForm = null;
            if ($formPairs !== null) {
                if ($forms !== [] || $files !== []) {
                    throw new OutboundRequestException('invalid_input', 'Choose one form representation.', [], true);
                }
                $serializedForm = ApiWireParameters::fromPairs((array) $formPairs);
            } elseif ($forms !== [] && $files === [] && strtolower((string) ($arguments['content_type'] ?? '')) !== 'multipart/form-data') {
                $serializedForm = $this->serializer->directQuery($forms);
                $forms = [];
            }
            $guard = $this->authority->guard($target, $config, $route, $authorize, $credential,
                checkCredential: true, checkCatalog: $specAssisted, checkProbe: $registeredProbe);
            $dispatch = function () use ($guard, $oauth, &$dispatched): void {
                $guard();
                if ($oauth !== null) {
                    ($oauth->guard)();
                }
                $dispatched = true;
            };
            $response = $registeredProbe
                ? $this->transport->forWebEndpoint($config->base_url, $config->verify_tls)->probe($config->base_url, $path, $wire['query'],
                    trustedHeaders: $wire['headers'], relay: $route, beforeDispatch: $dispatch)
                : $this->transport->forWebEndpoint($config->base_url, $config->verify_tls)->request(
                    $config->base_url, $method, $path, $wire['query'], $arguments['body_json'] ?? null, $wire['headers'],
                    $arguments['body_text'] ?? null, $arguments['content_type'] ?? null, $forms, $files,
                    relay: $route, beforeDispatch: $dispatch, bodyBase64: $arguments['body_base64'] ?? null, serializedForm: $serializedForm,
                );
            // The API outcome is already known. An auth challenge or result
            // projection failure must never make a successful write look unsent.
            $observationFailed = false;
            if ($oauth !== null) {
                try {
                    ($oauth->observe)($response);
                } catch (Throwable) {
                    $observationFailed = true;
                }
            }
            try {
                $projection = $this->projection->project($response, $secrets);
            } catch (Throwable) {
                $projection = ['http_status' => $response->status, 'data_format' => 'unavailable', 'data' => null,
                    'projection' => ['complete' => false]];
            }
            if ($observationFailed) {
                $projection['oauth_observation'] = 'unavailable';
            }
            $success = $response->status >= 200 && $response->status < 300;
            $unknown = ! $success && ! $read;
            $code = $success ? null : ($unknown ? 'outcome_unknown' : 'upstream_http_error');
            $this->activity->record(CorrelationId::current(), $operation, $success ? 'success' : ($unknown ? 'unknown' : 'failure'),
                $target, $code, ['http_status' => $response->status, 'api_operation' => $identity,
                    'effect_unconfirmed' => $unknown, 'retry_safe' => false]);

            return ['ok' => $success, 'target_id' => $targetId, 'outcome' => $success ? 'completed' : ($unknown ? 'unknown' : 'failed'),
                ...($code === null ? [] : ['error' => ['code' => $code, 'diagnostic_reference' => CorrelationId::current(),
                    'next_step' => OperationDiagnostics::nextStep($code)], 'retry_safe' => false]), ...$projection];
        } catch (OutboundRequestException $exception) {
            $unknown = $dispatched && ! $read && ! $exception->preDispatch;

            return $this->failed($operation, $target, $unknown ? 'outcome_unknown' : $exception->reason,
                [...$exception->details, 'request_not_sent' => ! $dispatched || $exception->preDispatch,
                    'effect_unconfirmed' => $unknown, 'retry_safe' => ! $dispatched || $exception->preDispatch, 'api_operation' => $identity], $unknown);
        } catch (UnsafeOutboundTarget $exception) {
            return $this->failed($operation, $target, 'unsafe_target', [...$exception->diagnostics(), 'request_not_sent' => true]);
        } catch (Throwable $exception) {
            $unknown = $dispatched && ! $read;

            return $this->failed($operation, $target, $unknown ? 'outcome_unknown' : ($dispatched ? 'runtime' : 'credential_unavailable'),
                ['exception_class' => $exception::class, 'request_not_sent' => ! $dispatched, 'api_operation' => $identity,
                    'effect_unconfirmed' => $unknown, 'retry_safe' => ! $dispatched], $unknown);
        }
    }

    /** @param array<array-key,mixed> $first
     * @param  array<string,string>  $second
     * @return array<array-key,mixed>
     */
    private function mergeHeaders(array $first, array $second): array
    {
        foreach ($second as $name => $value) {
            foreach (array_keys($first) as $existing) {
                if (is_string($existing) && strcasecmp($existing, $name) === 0) {
                    throw new OutboundRequestException('invalid_input', 'Duplicate API header names are ambiguous.', [], true);
                }
            }
            $first[$name] = $value;
        }

        return $first;
    }

    /** @param Closure():bool $authorize
     * @param  (Closure():bool)|null  $discoveryGuard
     * @return Closure():bool
     */
    private function combinedGuard(Closure $authorize, ?Closure $discoveryGuard): Closure
    {
        return static fn (): bool => $authorize() && ($discoveryGuard === null || $discoveryGuard());
    }

    private function target(User $user, string $id, GatewayPermission $permission): ?Target
    {
        if (preg_match('/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/D', $id) !== 1) {
            return null;
        }

        return $this->access->scopeTargets(Target::query(), $user, $permission)
            ->where('connector_type', GenericRestTargetConfig::TYPE)->where('target_id', $id)->first();
    }

    /** @param array<string,mixed> $details
     * @return array<string,mixed>
     */
    private function failed(string $operation, ?Target $target, string $code, array $details = [], bool $unknown = false): array
    {
        $reference = CorrelationId::current();
        $this->activity->record($reference, $operation, $unknown ? 'unknown' : 'failure', $target, $code, $details);

        $evidence = OperationDiagnostics::publicFailureEvidence($details);

        return ['ok' => false, 'error' => ['code' => $code,
            ...($evidence === [] ? [] : ['diagnostics' => $evidence]),
            'message' => $unknown ? 'The provider may have applied the change; reconcile remote state before retrying.' : 'REST API operation could not complete.',
            'next_step' => in_array($code, ['catalog_unavailable', 'operation_definition_unavailable'], true)
                ? 'Configure or inspect the optional OpenAPI source, or use an independently authorized explicit method and relative path.'
                : OperationDiagnostics::nextStep($code, $details, $operation),
            'diagnostic_reference' => $reference],
            'outcome' => $unknown ? 'unknown' : 'failed', 'retry_safe' => $details['retry_safe'] ?? false];
    }
}
