<?php

namespace App\Infrastructure\Http\Api;

use App\Infrastructure\Http\OutboundRequestException;
use App\Support\OperationDiagnostics;
use Closure;
use GuzzleHttp\Psr7\Uri;
use GuzzleHttp\Psr7\UriResolver;
use InvalidArgumentException;
use Psr\Http\Message\UriInterface;

/**
 * Request-local document graph. Resolve only references actually traversed by
 * the selected catalog page; no crawling, filesystem lookup or API authority.
 * URI rewriting preserves external document identity for nested references.
 */
final class OpenApiDocumentReferences
{
    /** @var array<string,mixed> */
    private array $documents = [];

    /** @var array<string,mixed> */
    private array $resolved = [];

    /** @var array<string,bool> */
    private array $unavailable = [];

    /** @var array<string,UriInterface> Resolved source-relative identities by projection key. */
    private array $referenceUris = [];

    /** @var array<string,array{unavailable_documents:int,first_failure:array<string,mixed>}> Safe evidence, never reference URLs or bodies. */
    private array $referenceFailures = [];

    /** @var array<string,int> Aggregate evidence from each distinct loaded reference document. */
    private array $referenceRepresentation = [];

    private readonly string $rootUri;

    /**
     * @param  array<string,mixed>  $root
     * @param  Closure(string):mixed  $load  Returns the parsed approved document or its descriptive representation, or null.
     * @param  array<string,mixed>  $rootRepresentation
     */
    public function __construct(string $rootUri, array $root, private readonly Closure $load, private readonly array $rootRepresentation = [])
    {
        // Use the URI resolver's identity for the already fetched root.
        $this->rootUri = (string) (new Uri($rootUri))->withFragment('');
        $this->documents[$this->rootUri] = $root;
    }

    /** @return array<string,mixed> */
    public function root(): array
    {
        // Keep the raw graph for pointer traversal and catalog counting.
        // Rebase only definitions the catalog actually needs.
        return $this->documents[$this->rootUri];
    }

    /**
     * A referenced Path Item needs all its normalized siblings before
     * conflict comparison, even when its operation is outside the page.
     *
     * @param  array<mixed,mixed>  $item
     * @return array<mixed,mixed>
     */
    public function normalizeRootPathItem(array $item): array
    {
        return $this->normalize($item, $this->rootUri, 'path');
    }

    /**
     * Inline Path Items have no reference merge. Only the selected operation
     * and inherited parameters need normalization; preserve other metadata.
     *
     * @param  array<mixed,mixed>  $path
     * @param  array<mixed,mixed>  $operation
     * @return array{array<mixed,mixed>,array<mixed,mixed>}
     */
    public function normalizeRootDefinition(array $path, array $operation): array
    {
        if (array_key_exists('parameters', $path)) {
            $path['parameters'] = $this->normalizeChildren($path['parameters'], $this->rootUri, 'parameter');
        }

        return [$path, $this->normalize($operation, $this->rootUri, 'operation')];
    }

    public function lookup(mixed $reference, string $role): mixed
    {
        if (! is_string($reference)) {
            return null;
        }
        // Only references resolved in their actual document context reach
        // lookup. Never reinterpret rejected/relative text against the root.
        $uri = $this->referenceUris[$reference] ?? null;
        if ($uri === null) {
            return null;
        }
        $documentUri = (string) $uri->withFragment('');
        $fragment = $uri->getFragment();
        // JSON Pointer or the whole document; schema dialect anchors and
        // dynamic scopes are deliberately not reported as fully resolved.
        if ($fragment !== '' && ! str_starts_with(rawurldecode($fragment), '/')) {
            return null;
        }
        if (! array_key_exists($documentUri, $this->documents)) {
            if (isset($this->unavailable[$documentUri])) {
                return null;
            }
            try {
                $document = ($this->load)($documentUri);
            } catch (OutboundRequestException $exception) {
                if (in_array($exception->reason, ['response_too_large', 'document_graph_budget_exhausted'], true)) {
                    $this->recordReferenceFailure('reference_capacity', [
                        'reason' => $exception->reason,
                        ...OperationDiagnostics::resourceLimitContext([
                            ...$exception->details, 'request_not_sent' => $exception->preDispatch,
                        ]),
                    ]);
                } elseif (isset($exception->details['openapi_timeout_seconds'])) {
                    $this->recordReferenceFailure('reference_transport', [
                        'reason' => $exception->reason,
                        ...OperationDiagnostics::publicFailureEvidence([
                            ...$exception->details, 'request_not_sent' => $exception->preDispatch,
                        ]),
                    ]);
                } elseif (in_array($exception->reason, ['document_json_decode_failed', 'document_inspection_failed'], true)) {
                    $kind = $exception->reason === 'document_json_decode_failed' ? 'reference_decode' : 'reference_inspection';
                    $this->recordReferenceFailure($kind, OperationDiagnostics::representationFailureContext(
                        (array) ($exception->details['representation_failure'] ?? []), operatorLog: true,
                    ));
                } else {
                    throw $exception;
                }
                $document = null;
            }
            if ($document instanceof OpenApiDocumentRepresentation) {
                if ($document->evidence !== []) {
                    $this->referenceRepresentation['affected_documents'] = ($this->referenceRepresentation['affected_documents'] ?? 0) + 1;
                    foreach (array_keys($document->evidence) as $kind) {
                        $this->referenceRepresentation[$kind] = ($this->referenceRepresentation[$kind] ?? 0) + 1;
                    }
                }
                $document = $document->value;
            }
            if (OpenApiDocumentRepresentation::members($document) === null && ! is_bool($document)) {
                $this->unavailable[$documentUri] = true;

                return null;
            }
            $this->documents[$documentUri] = $document;
        }
        $value = $this->documents[$documentUri];
        if ($fragment !== '') {
            foreach (explode('/', substr(rawurldecode($fragment), 1)) as $part) {
                $part = str_replace(['~1', '~0'], ['/', '~'], $part);
                if (($members = OpenApiDocumentRepresentation::members($value)) === null || ! array_key_exists($part, $members)) {
                    return null;
                }
                $value = $members[$part];
            }
        }
        $value = $this->normalize($value, $documentUri, $role);
        // Provide the exact referenced definitions (including recursion) to
        // callers of capability-detail instead of claiming completeness
        // while returning unusable dangling pointers.
        if (OpenApiDocumentRepresentation::members($value) !== null || is_bool($value)) {
            $this->resolved[$this->referenceKey($uri)] = $value;
        }

        return $value;
    }

    /**
     * @param  list<list<array-key>>  $numericPaths
     * @return array<string,mixed>
     */
    public function resolved(array &$numericPaths = []): array
    {
        return OpenApiDocumentRepresentation::project($this->resolved, $numericPaths);
    }

    /** Safe document-scoped representation evidence, not executable completeness.
     * @param  list<list<array-key>>  $resolvedNumericPaths
     * @return array<string,mixed>
     */
    public function documentRepresentation(array $resolvedNumericPaths = []): array
    {
        $evidence = [
            ...($this->rootRepresentation !== [] ? ['root' => $this->rootRepresentation] : []),
            ...($this->referenceRepresentation !== [] ? ['references' => $this->referenceRepresentation] : []),
            ...($resolvedNumericPaths !== [] ? ['resolved_references' => OpenApiDocumentRepresentation::numericEvidence($resolvedNumericPaths)] : []),
        ];

        return $evidence === [] ? [] : ['document_representation' => $evidence];
    }

    /** @return array<string,array{unavailable_documents:int,first_failure:array<string,mixed>}> */
    public function referenceEvidence(bool $operatorLog = false): array
    {
        $evidence = $this->referenceFailures;
        if (! $operatorLog && isset($evidence['reference_inspection'])) {
            $evidence['reference_inspection']['first_failure'] = OperationDiagnostics::representationFailureContext(
                $evidence['reference_inspection']['first_failure'],
            );
        }

        return $evidence;
    }

    /**
     * Keep reference evidence together when forwarding catalog projections.
     *
     * @param  array<string,mixed>  $result
     * @return array<string,mixed>
     */
    public static function projectedEvidence(array $result): array
    {
        return array_intersect_key($result, ['reference_capacity' => true, 'reference_transport' => true, 'reference_decode' => true, 'reference_inspection' => true, 'document_representation' => true]);
    }

    /** @param array<string,mixed> $evidence */
    private function recordReferenceFailure(string $kind, array $evidence): void
    {
        $this->referenceFailures[$kind] ??= ['unavailable_documents' => 0, 'first_failure' => $evidence];
        $this->referenceFailures[$kind]['unavailable_documents']++;
    }

    /** Rebase references at known schema-bearing and OpenAPI locations. */
    private function normalize(mixed $value, string $source, string $role): mixed
    {
        $sourceValue = $value;
        if (($members = OpenApiDocumentRepresentation::members($value)) === null) {
            return $value;
        }
        $value = $members;
        if ($role === 'schema' && (array_key_exists('$id', $value) || array_key_exists('id', $value))) {
            return $sourceValue; // Different base scopes are reported as partial.
        }
        if (is_string($value['$ref'] ?? null)) {
            $uri = self::resolveUri($source, $value['$ref'], $this->rootUri);
            if ($uri === null) {
                // Keep the unresolved reference marker without retaining
                // private URL data or letting another source resolve it.
                $value['$ref'] = null;
            } else {
                $key = $this->referenceKey($uri);
                $this->referenceUris[$key] = $uri;
                $value['$ref'] = $key;
            }
        }

        foreach ($value as $key => &$part) {
            if ($role === 'schema') {
                // Map keys are instance property names, not vocabulary.
                // Even "default", "$id", "$ref" and "x-..." may be names.
                if (in_array($key, ['properties', 'patternProperties', '$defs', 'definitions', 'dependentSchemas', 'dependencies', 'allOf', 'anyOf', 'oneOf', 'prefixItems'], true)) {
                    $part = $this->normalizeChildren($part, $source, 'schema');
                } elseif ($key === 'items' && ($items = OpenApiDocumentRepresentation::members($part)) !== null && array_is_list($items)) {
                    $part = $this->normalizeChildren($part, $source, 'schema');
                } elseif (in_array($key, ['items', 'not', 'if', 'then', 'else', 'contains', 'additionalProperties', 'additionalItems',
                    'unevaluatedProperties', 'unevaluatedItems', 'propertyNames', 'contentSchema'], true)) {
                    $part = $this->normalize($part, $source, 'schema');
                }
            } elseif ($role === 'path') {
                if ($key === 'parameters') {
                    $part = $this->normalizeChildren($part, $source, 'parameter');
                } elseif ($key === 'additionalOperations') {
                    $part = $this->normalizeChildren($part, $source, 'operation');
                } elseif (is_string($key) && ! str_starts_with($key, 'x-') && ! in_array($key, ['$ref', 'summary', 'description', 'servers'], true)) {
                    $part = $this->normalize($part, $source, 'operation');
                }
            } elseif ($role === 'operation') {
                if ($key === 'parameters') {
                    $part = $this->normalizeChildren($part, $source, 'parameter');
                } elseif ($key === 'requestBody') {
                    $part = $this->normalize($part, $source, 'body');
                }
            } elseif (in_array($role, ['parameter', 'body', 'media'], true)) {
                if ($key === 'schema' || ($role === 'media' && $key === 'itemSchema')) {
                    $part = $this->normalize($part, $source, 'schema');
                } elseif ($key === 'content') {
                    $part = $this->normalizeChildren($part, $source, 'media');
                } elseif ($key === 'items' && $role === 'parameter') {
                    // Swagger 2 non-body parameter Items Object.
                    $part = $this->normalize($part, $source, 'schema');
                }
            }
        }
        unset($part);

        return OpenApiDocumentRepresentation::withMembers($sourceValue, $value);
    }

    private function normalizeChildren(mixed $value, string $source, string $role): mixed
    {
        if (($members = OpenApiDocumentRepresentation::members($value)) === null) {
            return $value;
        }
        foreach ($members as &$child) {
            $child = $this->normalize($child, $source, $role);
        }
        unset($child);

        return OpenApiDocumentRepresentation::withMembers($value, $members);
    }

    /** Do not inject a registered private routing query into projected schemas. */
    private function referenceKey(UriInterface $uri): string
    {
        if ($uri->getQuery() !== '' && (string) $uri->withFragment('') === $this->rootUri) {
            return '#'.$uri->getFragment();
        }

        return (string) $uri;
    }

    public static function resolveUri(string $base, string $reference, ?string $registeredRoot = null): ?UriInterface
    {
        if (preg_match('/[\x00-\x20\x7f\\\\]/', $reference) === 1
            || preg_match('/%(?![a-fA-F0-9]{2})/', $reference) === 1) {
            return null;
        }
        try {
            $uri = UriResolver::resolve(new Uri($base), new Uri($reference));
            // An explicit empty query clears the inherited query. PSR-7
            // cannot represent the distinction between absent and empty.
            if (parse_url($reference, PHP_URL_QUERY) === '') {
                $uri = $uri->withQuery('');
            }
        } catch (InvalidArgumentException) {
            return null;
        }
        // A local pointer inherits the registered root's query. This is not
        // permission to select a new query-bearing destination from a schema.
        if (! in_array($uri->getScheme(), ['https', 'http'], true) || $uri->getHost() === '' || $uri->getUserInfo() !== ''
            || ($uri->getQuery() !== '' && (string) $uri->withFragment('') !== $registeredRoot)) {
            return null;
        }

        return $uri;
    }

    public static function origin(string $url): string
    {
        $uri = new Uri($url);

        return $uri->getScheme().'://'.$uri->getAuthority();
    }

    public static function unavailable(): never
    {
        throw new OutboundRequestException('catalog_unavailable', 'The OpenAPI description exceeds its configured document budget or is unavailable.', [], true);
    }
}
