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
use App\Infrastructure\Http\UnsafeOutboundTarget;
use Closure;
use InvalidArgumentException;

/** Registered optional source and explicitly selected document authentication. */
final readonly class RestCatalogSource
{
    public function __construct(private SafeHttpClient $http, private OpenApiOperationCatalog $catalog, private ApiHttpBudgets $budgets) {}

    /** @param Closure():void $guard
     * @param  list<string>  $apiSecrets
     */
    public function open(GenericRestTargetConfig $config, ?LocalSocks5Route $relay, Closure $guard, array $apiSecrets = [], ?RestAuthentication $apiAuthentication = null, ?Closure $observeApiResponse = null): OpenApiDocumentReferences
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
        $budget = $this->budgets->restCatalog($remaining);
        $read = function (string $uri) use ($config, $root, $reuse, $origin, $origins, $authentication, $guard, $relay, $budget, $secrets, $observeApiResponse, &$remaining): ?string {
            $guard();
            if (hrtime(true) >= $budget->deadlineNs) {
                return null;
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
                try {
                    $response = $this->http->getApiDocument($uri, $relay, $guard, $auth['headers'], $auth['query'], $budget);
                } catch (UnsafeOutboundTarget|OutboundRequestException $exception) {
                    if ($exception instanceof OutboundRequestException
                        && in_array($exception->reason, ['forbidden', 'target_changed', 'target_paused', 'relay_unavailable', 'document_auth_query_conflict', 'response_too_large'], true)) {
                        throw $exception;
                    }

                    return null;
                }
                if ($reuse && $uri === $root && $observeApiResponse !== null) {
                    $observeApiResponse($response);
                }
                if ($response->status < 200 || $response->status >= 300) {
                    return null;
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
            if (! ApiCredentialEcho::project($document, $secrets)['complete']) {
                return null;
            }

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
        if (! ApiCredentialEcho::project(json_encode($spec, JSON_THROW_ON_ERROR), $secrets)['complete']) {
            OpenApiDocumentReferences::unavailable();
        }

        return new OpenApiDocumentReferences($root, $spec, function (string $uri) use ($read, $secrets): mixed {
            $bytes = $read($uri);
            if ($bytes === null) {
                return null;
            }
            try {
                $parsed = $this->catalog->parseDocument($bytes);

                return ApiCredentialEcho::project(json_encode($parsed, JSON_THROW_ON_ERROR), $secrets)['complete'] ? $parsed : null;
            } catch (OpenApiJsonParseFailure $exception) {
                $remote = OpenApiDocumentReferences::origin($uri) !== RestDocumentBundle::ORIGIN;
                throw new OutboundRequestException('document_json_decode_failed', $exception->getMessage(), [
                    'representation_failure' => $exception->evidence($remote),
                ], ! $remote);
            } catch (InvalidArgumentException) {
                return null;
            }
        });
    }
}
