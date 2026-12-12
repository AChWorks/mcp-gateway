<?php

namespace App\Infrastructure\Http\Api;

use Closure;
use InvalidArgumentException;
use JsonException;
use Symfony\Component\Yaml\Exception\ParseException;
use Symfony\Component\Yaml\Yaml;

/**
 * A reusable, pure OpenAPI operation reader. Specs are provider data only:
 * they never choose an outbound destination, credential, permission or PHP
 * executable. Unknown compatible new path/method entries need no code edits.
 */
final class OpenApiOperationCatalog
{
    private const JSON_DECODE_DEPTH = 128;

    /** @return array<string, mixed> */
    public function parse(string $document): array
    {
        $result = $this->parseDocument($document);
        if (! is_array($result)
            || ! is_string($result['openapi'] ?? $result['swagger'] ?? null)
            || ! is_array($result['paths'] ?? null)) {
            throw new InvalidArgumentException('API description does not expose an OpenAPI path catalog.');
        }

        return $result;
    }

    public function parseDocument(string $document): mixed
    {
        try {
            $result = self::isJsonDocument($document)
                ? json_decode($document, true, self::JSON_DECODE_DEPTH, JSON_THROW_ON_ERROR)
                : Yaml::parse($document);
        } catch (JsonException $exception) {
            throw new OpenApiJsonParseFailure($exception, self::JSON_DECODE_DEPTH);
        } catch (ParseException $exception) {
            throw new InvalidArgumentException('API description cannot be parsed.', previous: $exception);
        }

        return $result;
    }

    private static function isJsonDocument(string $document): bool
    {
        return str_starts_with(ltrim($document), '{');
    }

    /** @param list<string> $secrets */
    public function describe(string $source, mixed $parsed, array $secrets = []): OpenApiDocumentRepresentation
    {
        return OpenApiDocumentRepresentation::fromParsed($source, $parsed, self::isJsonDocument($source), self::JSON_DECODE_DEPTH, $secrets);
    }

    /**
     * @param  array<string, mixed>  $spec
     * @param  (Closure(array<string,mixed>):bool)|null  $summaryFilter
     * @return array{operations:list<array<string,mixed>>,next_offset:?int,total:int,catalog_projection?:array{complete:bool,issues:array<string,int>},definition_projections?:list<array{complete:?bool,schema_inspected:bool,issues:list<string>,representation?:array<string,mixed>}>,resolved_references?:array<string,mixed>,document_representation?:array<string,mixed>,reference_capacity?:array<string,mixed>,reference_decode?:array<string,mixed>,reference_inspection?:array<string,mixed>}
     */
    public function page(array $spec, int $offset = 0, int $limit = 20, ?string $search = null,
        bool $summaryOnly = false, ?string $exactMethod = null, ?string $exactPath = null, ?Closure $summaryFilter = null, bool $withProjection = false, bool $includeWireMetadata = false, ?OpenApiDocumentReferences $references = null): array
    {
        if ($offset < 0 || $limit < 1 || $limit > 100) {
            throw new InvalidArgumentException('Invalid API catalog pagination.');
        }
        $items = [];
        $total = 0;
        $catalogIssues = [];
        if ($includeWireMetadata) {
            $version = $spec['openapi'] ?? $spec['swagger'] ?? '';
            if (! is_string($version) || preg_match('/^(?:2\.0|3\.[012]\.\d+)$/D', $version) !== 1) {
                $catalogIssues['unsupported_specification_version'] = 1;
            }
            if (array_key_exists('jsonSchemaDialect', $spec) && ! self::supportedDialect($spec['jsonSchemaDialect'])) {
                $catalogIssues['unsupported_schema_dialect'] = 1;
            }
        }
        $definitionsEvidence = [];
        foreach ((array) $spec['paths'] as $path => $definitions) {
            if (is_string($path) && str_starts_with($path, 'x-')) {
                continue;
            }
            if (! is_string($path) || ! str_starts_with($path, '/') || ($definitions = OpenApiDocumentRepresentation::members($definitions)) === null) {
                $catalogIssues['invalid_path_item'] = ($catalogIssues['invalid_path_item'] ?? 0) + 1;

                continue;
            }
            $pathIssues = [];
            $referencedPath = array_key_exists('$ref', $definitions);
            if ($references !== null && $referencedPath) {
                $definitions = $references->normalizeRootPathItem($definitions);
            }
            $definitions = $this->pathItem($spec, $definitions, $pathIssues, $references);
            if (array_key_exists('additionalOperations', $definitions)) {
                $additional = $definitions['additionalOperations'];
                unset($definitions['additionalOperations']);
                if (! $includeWireMetadata || ($additional = OpenApiDocumentRepresentation::members($additional)) === null) {
                    $pathIssues[] = 'unsupported_additional_operations';
                } else {
                    foreach ($additional as $method => $definition) {
                        if (! is_string($method) || preg_match('/^[A-Z][A-Z0-9-]*$/D', $method) !== 1
                            || array_key_exists(strtolower($method), $definitions)) {
                            $pathIssues[] = 'invalid_additional_operation';

                            continue;
                        }
                        $definitions[strtolower($method)] = $definition;
                    }
                }
            }
            foreach (array_unique($pathIssues) as $issue) {
                $catalogIssues[$issue] = ($catalogIssues[$issue] ?? 0) + 1;
            }
            foreach ($definitions as $method => $operation) {
                if (! is_string($method)
                    || ! preg_match('/^[a-z][a-z0-9-]*$/D', $method)
                    || str_starts_with($method, 'x-')
                    || in_array($method, ['parameters', 'servers', 'summary', 'description'], true)) {
                    continue;
                }
                if (($operation = OpenApiDocumentRepresentation::members($operation)) === null) {
                    $catalogIssues['invalid_operation'] = ($catalogIssues['invalid_operation'] ?? 0) + 1;

                    continue;
                }
                if (($exactMethod !== null && strtoupper($method) !== $exactMethod)
                    || ($exactPath !== null && $path !== $exactPath)) {
                    continue;
                }
                $summary = is_string($operation['summary'] ?? null) ? $operation['summary'] : '';
                $operationId = is_string($operation['operationId'] ?? null) ? $operation['operationId'] : '';
                $tags = array_values(array_filter((array) OpenApiDocumentRepresentation::native($operation['tags'] ?? []), 'is_string'));
                if ($search !== null && $search !== ''
                    && mb_stripos($path.' '.$method.' '.$summary.' '.$operationId.' '.implode(' ', $tags), $search, 0, 'UTF-8') === false) {
                    continue;
                }
                $identity = null;
                // Count the actual matching catalog, not just matches in a
                // returned window. Never expand schemas of skipped entries.
                if ($summaryFilter !== null) {
                    $identity = $this->identity($path, $method, $operationId, $summary, $tags);
                    if (! $summaryFilter($identity)) {
                        continue;
                    }
                }
                $position = $total++;
                if ($position < $offset || count($items) >= $limit) {
                    continue;
                }
                $identity ??= $this->identity($path, $method, $operationId, $summary, $tags);
                if ($summaryOnly && ! $withProjection) {
                    $items[] = $identity;

                    continue;
                }
                // Inspect only selected definitions. Summary mode checks
                // reference objects but never expands/traverses schemas.
                [$definitionPath, $definitionOperation] = $references !== null && ! $referencedPath
                    ? $references->normalizeRootDefinition($definitions, $operation)
                    : [$definitions, $operation];
                $definition = $this->definition($spec, $definitionPath, $definitionOperation, $summaryOnly, $withProjection, $pathIssues, $includeWireMetadata, $references);
                $numericPaths = [];
                $fields = OpenApiDocumentRepresentation::project($definition['fields'], $numericPaths);
                $items[] = $summaryOnly ? $identity : [...$identity, ...$fields];
                if ($withProjection) {
                    $definitionsEvidence[] = [
                        ...$definition['projection'],
                        ...($numericPaths !== [] ? ['representation' => OpenApiDocumentRepresentation::numericEvidence($numericPaths)] : []),
                    ];
                }
            }
        }

        $resolvedNumericPaths = [];
        $resolved = $references !== null && ! $summaryOnly ? $references->resolved($resolvedNumericPaths) : null;

        return [
            'operations' => $items,
            'next_offset' => $total > $offset + $limit ? $offset + $limit : null,
            'total' => $total,
            ...($withProjection ? ['catalog_projection' => ['complete' => $catalogIssues === [], 'issues' => $catalogIssues],
                'definition_projections' => $definitionsEvidence] : []),
            ...($resolved !== null ? ['resolved_references' => $resolved] : []),
            ...($references?->referenceEvidence() ?? []),
            ...($references?->documentRepresentation($resolvedNumericPaths) ?? []),
        ];
    }

    /**
     * Only resolve document-local Path Items. Unresolved/cyclic references
     * and conflicting siblings are evidence of unknown operations, not empty
     * paths. Keep explicit inline members and any resolved nonconflicting ones.
     *
     * @param  array<string,mixed>  $spec
     * @param  array<mixed,mixed>  $item
     * @param  list<string>  $issues
     * @return array<mixed,mixed>
     */
    private function pathItem(array $spec, array $item, array &$issues, ?OpenApiDocumentReferences $references): array
    {
        $layers = [];
        $seen = [];
        while (array_key_exists('$ref', $item)) {
            $ref = $item['$ref'];
            unset($item['$ref']);
            $layers[] = $item;
            $next = $this->localReference($spec, $ref, $references, 'path');
            if (! is_string($ref) || ($next = OpenApiDocumentRepresentation::members($next)) === null || isset($seen[$ref])) {
                $issues[] = 'unresolved_path_item';
                $item = [];

                break;
            }
            $seen[$ref] = true;
            $item = $next;
        }
        foreach (array_reverse($layers) as $layer) {
            foreach ($layer as $key => $value) {
                if (array_key_exists($key, $item) && $item[$key] !== $value
                    && OpenApiDocumentRepresentation::native($item[$key]) !== OpenApiDocumentRepresentation::native($value)) {
                    $issues[] = 'conflicting_path_item';
                }
                $item[$key] = $value;
            }
        }

        return $item;
    }

    /**
     * @param  array<string,mixed>  $spec
     * @param  array<mixed,mixed>  $path
     * @param  array<mixed,mixed>  $operation
     * @param  list<string>  $issues
     * @return array{fields:array<string,mixed>,projection:array{complete:?bool,schema_inspected:bool,issues:list<string>}}
     */
    private function definition(array $spec, array $path, array $operation, bool $summaryOnly, bool $withProjection, array $issues, bool $includeWireMetadata, ?OpenApiDocumentReferences $references): array
    {
        if (array_key_exists('$ref', $operation)) {
            $issues[] = 'unsupported_operation_reference';
        }
        if ($includeWireMetadata && array_key_exists('jsonSchemaDialect', $spec) && ! self::supportedDialect($spec['jsonSchemaDialect'])) {
            $issues[] = 'unsupported_schema_dialect';
        }
        // An operation overrides its path-level parameter with the same
        // (name, in) identity. Do not collapse unresolved references into
        // invented identities or erase evidence of malformed definitions.
        $resolvedEntries = [];
        foreach ([$path, $operation] as $source) {
            if (array_key_exists('parameters', $source) && OpenApiDocumentRepresentation::members($source['parameters']) === null) {
                $issues[] = 'invalid_parameters';
            }
            $sourceIdentities = [];
            foreach (OpenApiDocumentRepresentation::members($source['parameters'] ?? null) ?? [] as $parameter) {
                if (($parameter = OpenApiDocumentRepresentation::members($parameter)) === null) {
                    $issues[] = 'invalid_parameter';

                    continue;
                }
                $resolved = $this->resolve($spec, $parameter, $complete, $references, 'parameter');
                if (! $complete || ! is_string($resolved['name'] ?? null) || ! is_string($resolved['in'] ?? null)) {
                    $issues[] = 'unresolved_parameter';
                    $resolvedEntries[] = $resolved;

                    continue;
                }
                $identity = json_encode([$resolved['in'], $resolved['name']], JSON_THROW_ON_ERROR);
                if (isset($sourceIdentities[$identity])) {
                    $issues[] = 'duplicate_parameter';
                }
                $sourceIdentities[$identity] = true;
                $resolvedEntries[$identity] = $resolved;
            }
        }
        $parameters = [];
        $schemaSeen = [];
        foreach ($resolvedEntries as $resolved) {
            if (array_key_exists('content', $resolved) && ! array_key_exists('schema', $resolved)) {
                if (! $includeWireMetadata) {
                    // The legacy native parameter shape cannot represent
                    // content-based parameters completely.
                    $issues[] = 'unsupported_parameter_content';
                } elseif (OpenApiDocumentRepresentation::members($resolved['content']) === null || count((array) $resolved['content']) !== 1) {
                    $issues[] = 'invalid_parameter_content';
                } elseif (! $summaryOnly) {
                    $content = (array) $resolved['content'];
                    foreach ($content as $media => $definition) {
                        if (OpenApiDocumentRepresentation::members($definition) === null) {
                            $issues[] = 'invalid_parameter_content';

                            continue;
                        }
                        $content[$media] = $this->mediaDefinition($spec, $definition, $withProjection,
                            $schemaSeen, $issues, $references, resolveMedia: true, inlineSchema: false);
                    }
                    $resolved['content'] = OpenApiDocumentRepresentation::withMembers($resolved['content'], $content);
                }
            }
            if (! $summaryOnly) {
                $schema = $resolved['schema'] ?? null;
                if ($includeWireMetadata && $schema === null && isset($spec['swagger'])) {
                    $schema = array_intersect_key($resolved, array_flip([
                        'type', 'format', 'items', 'default', 'enum', 'minimum', 'maximum',
                        'minLength', 'maxLength', 'pattern', 'minItems', 'maxItems', 'uniqueItems',
                    ]));
                    $schema = $schema === [] ? null : $schema;
                }
                if ($withProjection && $schema !== null && ! $this->schemaReferencesComplete($spec, $schema, $schemaSeen, references: $references)) {
                    $issues[] = 'unresolved_schema_reference';
                }
                // Swagger 2 defaults arrays to csv, unlike OAS 3 query
                // form/explode. Carry the effective format into shared wire
                // assembly without changing the legacy native projection.
                if ($includeWireMetadata && ($spec['swagger'] ?? null) === '2.0'
                    && ($resolved['type'] ?? null) === 'array' && ! array_key_exists('collectionFormat', $resolved)) {
                    $resolved['collectionFormat'] = 'csv';
                }
                $parameters[] = [
                    'name' => OpenApiDocumentRepresentation::native($resolved['name'] ?? null),
                    'in' => OpenApiDocumentRepresentation::native($resolved['in'] ?? null),
                    'required' => OpenApiDocumentRepresentation::native($resolved['required'] ?? false),
                    'schema' => $schema,
                    ...($includeWireMetadata ? [
                        ...OpenApiDocumentRepresentation::native(array_intersect_key($resolved, array_flip([
                            'style', 'explode', 'allowReserved', 'allowEmptyValue', 'collectionFormat',
                        ]))),
                        ...array_intersect_key($resolved, array_flip(['content', 'description', 'deprecated'])),
                    ] : []),
                ];
            }
        }
        if (array_key_exists('requestBody', $operation) && OpenApiDocumentRepresentation::members($operation['requestBody']) === null) {
            $issues[] = 'invalid_request_body';
        }
        $bodyValue = $operation['requestBody'] ?? [];
        $body = $this->resolve($spec, OpenApiDocumentRepresentation::members($bodyValue) ?? (array) OpenApiDocumentRepresentation::native($bodyValue), $complete, $references, 'body');
        if (! $complete || (array_key_exists('requestBody', $operation) && OpenApiDocumentRepresentation::members($body['content'] ?? null) === null)) {
            $issues[] = 'unresolved_request_body';
        }
        if (! $summaryOnly) {
            if ($body === [] && isset($spec['swagger'])) {
                $body = $this->swagger2RequestBody($spec, $operation, $resolvedEntries);
            }
            if (($content = OpenApiDocumentRepresentation::members($body['content'] ?? null)) !== null) {
                foreach ($content as $media => $definition) {
                    if (OpenApiDocumentRepresentation::members($definition) === null) {
                        $issues[] = 'invalid_request_body';

                        continue;
                    }
                    $content[$media] = $this->mediaDefinition($spec, $definition, $withProjection,
                        $schemaSeen, $issues, $references, resolveMedia: $includeWireMetadata, inlineSchema: true);
                }
                $body['content'] = OpenApiDocumentRepresentation::withMembers($body['content'], $content);
            }
        }
        $issues = array_values(array_unique($issues));

        return ['fields' => $summaryOnly ? [] : [
            'parameters' => $parameters,
            'request_body' => $body !== [] ? [
                'required' => OpenApiDocumentRepresentation::native($body['required'] ?? false),
                'content' => $body['content'] ?? null,
            ] : null,
            ...($includeWireMetadata ? [
                'specification_version' => $spec['openapi'] ?? $spec['swagger'] ?? null,
                'security' => $operation['security'] ?? $spec['security'] ?? [],
                'security_schemes' => (OpenApiDocumentRepresentation::members($spec['components'] ?? null) ?? [])['securitySchemes'] ?? $spec['securityDefinitions'] ?? [],
                'servers' => $operation['servers'] ?? $path['servers'] ?? $spec['servers'] ?? [],
            ] : []),
        ], 'projection' => [
            'complete' => $issues !== [] ? false : ($summaryOnly ? null : true),
            'schema_inspected' => ! $summaryOnly && $withProjection,
            'issues' => $issues,
        ]];
    }

    /**
     * Resolve content-map Reference Objects before inspecting their schemas.
     * OAS 3.2 permits reusable Media Type Objects in parameters and bodies.
     * Preserve unresolved references as evidence rather than advertising a
     * complete empty media definition. Legacy projection retains its shape.
     *
     * @param  array<string,mixed>  $spec
     * @param  array<string,mixed>|\stdClass  $definition
     * @param  array<string,bool>  $schemaSeen
     * @param  list<string>  $issues
     * @return array<string,mixed>
     */
    private function mediaDefinition(array $spec, array|\stdClass $definition, bool $withProjection, array &$schemaSeen, array &$issues,
        ?OpenApiDocumentReferences $references, bool $resolveMedia, bool $inlineSchema): array|\stdClass
    {
        $sourceDefinition = $definition;
        $definition = (array) $definition;
        if ($resolveMedia) {
            $definition = $this->resolve($spec, $definition, $complete, $references, 'media', $sourceDefinition);
            if (! $complete) {
                $issues[] = 'unresolved_media_type_reference';

                return OpenApiDocumentRepresentation::withMembers($sourceDefinition, $definition);
            }
        }
        foreach ($resolveMedia ? ['schema', 'itemSchema'] : ['schema'] as $key) {
            if (! array_key_exists($key, $definition)) {
                continue;
            }
            if ($withProjection && ! $this->schemaReferencesComplete($spec, $definition[$key], $schemaSeen, references: $references)) {
                $issues[] = 'unresolved_schema_reference';
            }
            if ($inlineSchema && OpenApiDocumentRepresentation::members($definition[$key]) !== null) {
                // Preserve recursive reference structure and schema siblings;
                // do not flatten an entire schema graph.
                $definition[$key] = $this->resolveSchema($spec, $definition[$key], $references);
            }
        }

        return OpenApiDocumentRepresentation::withMembers($sourceDefinition, $definition);
    }

    /** @param list<string> $tags
     * @return array{method:string,path:string,operation_id:?string,summary:string,tags:list<string>}
     */
    private function identity(string $path, string $method, string $operationId, string $summary, array $tags): array
    {
        return [
            'method' => strtoupper($method), 'path' => $path,
            'operation_id' => $operationId !== '' ? $operationId : null,
            'summary' => $summary, 'tags' => $tags,
        ];
    }

    /**
     * Swagger 2 represents request bodies as body/formData parameters rather
     * than OpenAPI 3 requestBody. Preserve their media types and required
     * form fields for clients discovering older Arvan product APIs.
     *
     * @param  array<string,mixed>  $spec
     * @param  array<string,mixed>  $operation
     * @param  list<mixed>  $entries
     * @return array<string,mixed>
     */
    private function swagger2RequestBody(array $spec, array $operation, array $entries): array
    {
        $body = null;
        $formProperties = [];
        $required = [];
        $filePart = false;
        foreach ($entries as $entry) {
            if (! is_array($entry)) {
                continue;
            }
            if (($entry['in'] ?? '') === 'body') {
                $body = $entry;
            } elseif (($entry['in'] ?? '') === 'formData' && is_string($entry['name'] ?? null)) {
                $name = $entry['name'];
                $isFile = ($entry['type'] ?? null) === 'file';
                $filePart = $filePart || $isFile;
                $formProperties[$name] = [
                    'type' => 'string',
                    ...($isFile ? ['format' => 'binary'] : (is_string($entry['type'] ?? null) ? ['type' => $entry['type']] : [])),
                    ...(OpenApiDocumentRepresentation::native($entry['description'] ?? null) ? ['description' => $entry['description']] : []),
                ];
                if (OpenApiDocumentRepresentation::native($entry['required'] ?? false)) {
                    $required[] = $name;
                }
            }
        }
        if ($body === null && $formProperties === []) {
            return [];
        }
        $consumes = $operation['consumes'] ?? $spec['consumes'] ?? [];
        $media = is_array($consumes) ? array_values(array_filter($consumes, 'is_string')) : [];
        if ($media === []) {
            $media = $formProperties !== [] ? [$filePart ? 'multipart/form-data' : 'application/x-www-form-urlencoded'] : ['application/json'];
        }
        $schema = $formProperties !== []
            ? ['type' => 'object', 'properties' => $formProperties, ...($required !== [] ? ['required' => $required] : [])]
            : ($body['schema'] ?? ['type' => $body['type'] ?? 'object']);

        return [
            'required' => $required !== [] || OpenApiDocumentRepresentation::native($body['required'] ?? false),
            'content' => array_fill_keys($media, ['schema' => $schema]),
        ];
    }

    /** @param array<string,mixed> $spec */
    private function localReference(array $spec, mixed $ref, ?OpenApiDocumentReferences $references, string $role): mixed
    {
        if ($references !== null) {
            return $references->lookup($ref, $role);
        }
        if (! is_string($ref) || ! str_starts_with($ref, '#/')) {
            return null;
        }
        $parts = explode('/', rawurldecode(substr($ref, 2)));
        $value = $spec;
        foreach ($parts as $part) {
            $part = str_replace(['~1', '~0'], ['/', '~'], $part);
            if (($members = OpenApiDocumentRepresentation::members($value)) === null || ! array_key_exists($part, $members)) {
                return null;
            }
            $value = $members[$part];
        }

        return $value;
    }

    /**
     * Reference Objects (parameters and request bodies), unlike schemas,
     * need an actual terminal object to provide their native fields.
     *
     * @param  array<string,mixed>  $spec
     * @param  array<string,mixed>  $entry
     *
     * @param-out bool $complete
     *
     * @return array<string,mixed>
     */
    private function resolve(array $spec, array $entry, ?bool &$complete = null, ?OpenApiDocumentReferences $references = null, string $role = 'parameter', mixed &$sourceValue = null): array
    {
        $complete = true;
        $seen = [];
        while (array_key_exists('$ref', $entry)) {
            $ref = $entry['$ref'];
            $value = $this->localReference($spec, $ref, $references, $role);
            if (! is_string($ref) || ($members = OpenApiDocumentRepresentation::members($value)) === null || isset($seen[$ref])) {
                $complete = false;

                return $entry;
            }
            $seen[$ref] = true;
            $sourceValue = $value;
            $entry = $members;
        }

        return $entry;
    }

    /**
     * Resolve the top-level schema alias for the existing native projection.
     * A schema may be recursive, boolean, or have meaningful ref siblings.
     *
     * @param  array<string,mixed>  $spec
     * @param  array<string,mixed>|\stdClass  $schema
     * @return array<string,mixed>|\stdClass|bool
     */
    private function resolveSchema(array $spec, array|\stdClass $schema, ?OpenApiDocumentReferences $references): array|\stdClass|bool
    {
        $seen = [];
        while (count($members = (array) $schema) === 1 && array_key_exists('$ref', $members)) {
            $ref = $members['$ref'];
            $value = $this->localReference($spec, $ref, $references, 'schema');
            if (! is_string($ref) || (OpenApiDocumentRepresentation::members($value) === null && ! is_bool($value)) || isset($seen[$ref])) {
                return $schema;
            }
            if (is_bool($value)) {
                return $value;
            }
            $seen[$ref] = true;
            $schema = $value;
        }

        return $schema;
    }

    /**
     * Validate reference availability only, not the schema's validity or
     * execution policy. Walk schema-bearing locations, never example/default
     * instance data. Repeated local refs (including recursion) need one visit.
     * Unsupported anchors/base changes are reported, never fetched externally.
     *
     * @param  array<string,mixed>  $spec
     * @param  array<string,bool>  $seen
     */
    private function schemaReferencesComplete(array $spec, mixed $schema, array &$seen, bool $documentBase = true, ?OpenApiDocumentReferences $references = null): bool
    {
        if (is_bool($schema)) {
            return true;
        }
        if (($schema = OpenApiDocumentRepresentation::members($schema)) === null) {
            return false;
        }
        $documentBase = $documentBase && ! array_key_exists('$id', $schema) && ! array_key_exists('id', $schema);
        if (! $documentBase || array_key_exists('$dynamicRef', $schema) || array_key_exists('$recursiveRef', $schema)
            || (array_key_exists('$schema', $schema) && ! self::supportedDialect($schema['$schema']))) {
            return false;
        }
        if (array_key_exists('$ref', $schema)) {
            $ref = $schema['$ref'];
            if (! is_string($ref) || (OpenApiDocumentRepresentation::members($value = $this->localReference($spec, $ref, $references, 'schema')) === null && ! is_bool($value))) {
                return false;
            }
            if (! isset($seen[$ref])) {
                $seen[$ref] = true;
                if (! $this->schemaReferencesComplete($spec, $value, $seen, references: $references)) {
                    unset($seen[$ref]);

                    return false;
                }
            }
        }
        foreach (['properties', 'patternProperties', '$defs', 'definitions', 'dependentSchemas'] as $key) {
            if (($children = OpenApiDocumentRepresentation::members($schema[$key] ?? null)) !== null) {
                foreach ($children as $child) {
                    if (! $this->schemaReferencesComplete($spec, $child, $seen, $documentBase, $references)) {
                        return false;
                    }
                }
            }
        }
        foreach (['allOf', 'anyOf', 'oneOf', 'prefixItems'] as $key) {
            if (($children = OpenApiDocumentRepresentation::members($schema[$key] ?? null)) !== null) {
                foreach ($children as $child) {
                    if (! $this->schemaReferencesComplete($spec, $child, $seen, $documentBase, $references)) {
                        return false;
                    }
                }
            }
        }
        foreach (['items', 'not', 'if', 'then', 'else', 'contains', 'additionalProperties', 'additionalItems',
            'unevaluatedProperties', 'unevaluatedItems', 'propertyNames', 'contentSchema'] as $key) {
            if (! array_key_exists($key, $schema)) {
                continue;
            }
            $child = $schema[$key];
            if ($key === 'items' && ($items = OpenApiDocumentRepresentation::members($child)) !== null && $items !== [] && array_is_list($items)) {
                foreach ($items as $item) {
                    if (! $this->schemaReferencesComplete($spec, $item, $seen, $documentBase, $references)) {
                        return false;
                    }
                }
            } elseif (! $this->schemaReferencesComplete($spec, $child, $seen, $documentBase, $references)) {
                return false;
            }
        }
        foreach (OpenApiDocumentRepresentation::members($schema['dependencies'] ?? null) ?? (array) OpenApiDocumentRepresentation::native($schema['dependencies'] ?? []) as $child) {
            if ((is_bool($child) || (($members = OpenApiDocumentRepresentation::members($child)) !== null && ! array_is_list($members)))
                && ! $this->schemaReferencesComplete($spec, $child, $seen, $documentBase, $references)) {
                return false;
            }
        }

        return true;
    }

    private static function supportedDialect(mixed $dialect): bool
    {
        return in_array($dialect, [
            'https://json-schema.org/draft/2020-12/schema',
            'https://spec.openapis.org/oas/3.1/dialect/base',
            'https://spec.openapis.org/oas/3.2/dialect/base',
        ], true);
    }
}
