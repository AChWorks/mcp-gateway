<?php

namespace App\Infrastructure\Connectors\GenericRest;

use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Http\Api\ApiCredentialEcho;
use App\Infrastructure\Http\Api\ApiHttpBudgets;
use App\Infrastructure\Http\Api\ApiWireParameters;
use App\Infrastructure\Http\Api\OpenApiDocumentReferences;
use App\Infrastructure\Http\Api\OpenApiJsonParseFailure;
use App\Infrastructure\Http\Api\OpenApiOperationCatalog;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpClient;
use Closure;
use InvalidArgumentException;
use JsonException;

/** Registered optional source and explicitly selected document authentication. */
final readonly class RestCatalogSource
{
    public function __construct(private SafeHttpClient $http, private OpenApiOperationCatalog $catalog, private ApiHttpBudgets $budgets) {}

    /** @param Closure():void $guard
     * @param  list<string>  $apiSecrets
     */
    public function open(GenericRestTargetConfig $config, ?LocalSocks5Route $relay, Closure $guard, array $apiSecrets = [], ?RestAuthentication $apiAuthentication = null, ?Closure $observeApiResponse = null, bool $descriptive = true): OpenApiDocumentReferences
    {
        $guard();
        $remaining = RestDocumentBundle::capacity();
        $root = $config->spec_url ?? RestDocumentBundle::uri($config->spec_entrypoint ?? 'openapi.yaml');
        $origin = OpenApiDocumentReferences::origin($root);
        $origins = array_unique([$origin, ...array_map(OpenApiDocumentReferences::origin(...), $config->reference_origins)]);
        $docAuth = $config->document_auth;
        $reuse = $config->usesApiDocumentAuth();
        if ($docAuth !== null && ($config->spec_url === null || ($docAuth['origin'] ?? null) !== $origin
            || ($reuse
                ? $apiAuthentication === null || $config->auth_mode === 'none'
                    || $origin !== OpenApiDocumentReferences::origin($config->base_url)
                : ! is_array($docAuth['bindings'] ?? null)))) {
            throw new OutboundRequestException('catalog_unavailable', 'Document credential binding changed.', [], true);
        }
        $authentication = $reuse ? $apiAuthentication : RestAuthentication::fromBindings($docAuth['bindings'] ?? []);
        if ($authentication === null) {
            OpenApiDocumentReferences::unavailable();
        }
        $secrets = ApiCredentialEcho::matchKeys([...$apiSecrets, ...$authentication->secrets()]);
        $budget = $this->budgets->restCatalog($remaining, $config->openapi_timeout_seconds);
        $read = function (string $uri) use ($config, $root, $reuse, $origin, $origins, $authentication, $guard, $relay, $budget, $secrets, $observeApiResponse, &$remaining): ?string {
            $guard();
            if (hrtime(true) >= $budget->deadlineNs) {
                throw new OutboundRequestException('network_failure', 'OpenAPI deadline expired before dispatch.', [
                    'openapi_timeout_seconds' => $budget->requestSeconds,
                    'failure_origin' => 'gateway_admission', 'failure_stage' => 'deadline_before_dispatch',
                ], true);
            }
            $documentOrigin = OpenApiDocumentReferences::origin($uri);
            if (! in_array($documentOrigin, $origins, true)) {
                return null; // No DNS lookup or send for unregistered origins.
            }
            if ($documentOrigin === RestDocumentBundle::ORIGIN) {
                if ($config->spec_url !== null) {
                    return null;
                }
                $path = rawurldecode(ltrim((string) parse_url($uri, PHP_URL_PATH), '/'));
                $document = $path === ($config->spec_entrypoint ?? 'openapi.yaml') ? $config->spec_document : ($config->spec_bundle[$path] ?? null);
            } else {
                // A usable document cannot be empty. At exact exhaustion
                // another fetch cannot contribute anything to this graph.
                if ($remaining === 0) {
                    throw new OutboundRequestException('document_graph_budget_exhausted', 'No document bytes remain in the current OpenAPI graph budget.', [
                        'limit_bytes' => 0, 'failure_origin' => 'gateway_admission', 'failure_stage' => 'admission',
                    ], true);
                }
                // A reused API credential belongs to the explicitly configured
                // document URL, never to references discovered inside it.
                // Separate document credentials retain their existing origin scope.
                $auth = ($reuse ? $uri === $root : $documentOrigin === $origin)
                    ? $authentication->apply(ApiWireParameters::fromPairs([]))
                    : ['headers' => [], 'query' => ApiWireParameters::fromPairs([])];
                $verified = $documentOrigin === $origin ? $config->spec_verify_tls
                    : ($documentOrigin !== OpenApiDocumentReferences::origin($config->base_url) || $config->verify_tls);
                $response = $this->http->forWebEndpoint($documentOrigin, $verified)->getApiDocument($uri, $relay, $guard, $auth['headers'], $auth['query'], $budget);
                if ($reuse && $uri === $root && $observeApiResponse !== null) {
                    $observeApiResponse($response);
                }
                if ($response->status < 200 || $response->status >= 300) {
                    throw new OutboundRequestException('catalog_unavailable', 'OpenAPI download returned an HTTP error.', [
                        'http_status' => $response->status, 'openapi_timeout_seconds' => $budget->requestSeconds,
                        'failure_origin' => 'downstream_http', 'failure_stage' => 'remote_http',
                    ]);
                }
                $document = $response->body;
            }
            if (! is_string($document)) {
                return null;
            }
            $bytes = strlen($document);
            if ($bytes > $remaining) {
                throw new OutboundRequestException('document_graph_budget_exhausted', 'The document exceeds the remaining decoded OpenAPI graph budget.', [
                    'limit_bytes' => $remaining, 'observed_bytes' => $bytes,
                    'failure_origin' => 'gateway_response', 'failure_stage' => 'response_body',
                ], $documentOrigin === RestDocumentBundle::ORIGIN);
            }
            $remaining -= $bytes;
            // A provider echo of configured secret material is not
            // descriptive metadata. Never disclose it as a schema or ref.
            $this->assertDocumentInspection($document, $secrets, $documentOrigin !== RestDocumentBundle::ORIGIN, $uri === $root);

            return $document;
        };
        $raw = $read($root);
        if ($raw === null) {
            OpenApiDocumentReferences::unavailable();
        }
        try {
            $spec = $this->catalog->parse($raw);
        } catch (OpenApiJsonParseFailure $exception) {
            $remote = $config->spec_url !== null;
            throw new OutboundRequestException('catalog_unavailable', $exception->getMessage(), [
                'representation_failure' => $exception->evidence($remote),
            ], ! $remote);
        }
        $this->assertParsedDocumentInspection($spec, $secrets, $config->spec_url !== null, true);

        $representation = $descriptive ? $this->catalog->describe($raw, $spec, $secrets) : null;
        $rootValue = $representation->value ?? $spec;

        return new OpenApiDocumentReferences($root, $rootValue, function (string $uri) use ($read, $secrets, $descriptive): mixed {
            $bytes = $read($uri);
            if ($bytes === null) {
                return null;
            }
            try {
                $parsed = $this->catalog->parseDocument($bytes);

                $this->assertParsedDocumentInspection($parsed, $secrets,
                    OpenApiDocumentReferences::origin($uri) !== RestDocumentBundle::ORIGIN, false);

                return $descriptive ? $this->catalog->describe($bytes, $parsed, $secrets) : $parsed;
            } catch (OpenApiJsonParseFailure $exception) {
                $remote = OpenApiDocumentReferences::origin($uri) !== RestDocumentBundle::ORIGIN;
                throw new OutboundRequestException('document_json_decode_failed', $exception->getMessage(), [
                    'representation_failure' => $exception->evidence($remote),
                ], ! $remote);
            } catch (InvalidArgumentException) {
                return null;
            }
        }, $representation->evidence ?? []);
    }

    /**
     * @param  list<string>  $secrets
     */
    private function assertDocumentInspection(string $document, array $secrets, bool $remote, bool $root): void
    {
        $failure = ApiCredentialEcho::inspectionFailure($document, $secrets);
        if ($failure === null) {
            return;
        }
        $reason = $failure === ApiCredentialEcho::CREDENTIAL_OVERLAP
            ? 'document_credential_overlap' : 'document_protective_inspection_incomplete';
        $this->documentRepresentationUnavailable($reason, $remote, $root);
    }

    /** @param list<string> $secrets */
    private function assertParsedDocumentInspection(mixed $document, array $secrets, bool $remote, bool $root): void
    {
        try {
            $serialized = json_encode($document, JSON_THROW_ON_ERROR);
        } catch (JsonException $exception) {
            // A successfully parsed document need not be serializable in the
            // native representation. Never substitute a different value.
            $this->documentRepresentationUnavailable('document_serialization_failed', $remote, $root, [
                'source_error_code' => $exception->getCode(),
                'source_error_message' => $exception->getMessage(),
            ]);
        }
        $this->assertDocumentInspection($serialized, $secrets, $remote, $root);
    }

    /** @param array<string,mixed> $native */
    private function documentRepresentationUnavailable(string $reason, bool $remote, bool $root, array $native = []): never
    {
        throw new OutboundRequestException($root ? 'catalog_unavailable' : 'document_inspection_failed',
            'API description representation is unavailable.', [
                'representation_failure' => [
                    'reason' => $reason,
                    'failure_origin' => $remote ? 'gateway_response' : 'gateway_admission',
                    'failure_stage' => $remote ? 'response_body' : 'admission',
                    'request_not_sent' => ! $remote,
                    ...$native,
                ],
            ], ! $remote);
    }
}
