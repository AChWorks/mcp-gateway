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
    /** @return array<string, mixed> */
    public function parse(string $document): array
    {
        try {
            $result = str_starts_with(ltrim($document), '{')
                ? json_decode($document, true, 128, JSON_THROW_ON_ERROR)
                : Yaml::parse($document);
        } catch (ParseException|JsonException $exception) {
            throw new InvalidArgumentException('API description cannot be parsed.', previous: $exception);
        }
        if (! is_array($result)
            || ! is_string($result['openapi'] ?? $result['swagger'] ?? null)
            || ! is_array($result['paths'] ?? null)) {
            throw new InvalidArgumentException('API description does not expose an OpenAPI path catalog.');
        }

        return $result;
    }

    /**
     * @param  array<string, mixed>  $spec
     * @param  (Closure(array<string,mixed>):bool)|null  $summaryFilter
     * @return array{operations:list<array<string, mixed>>,next_offset:?int,total:int}
     */
    public function page(array $spec, int $offset = 0, int $limit = 20, ?string $search = null,
        bool $summaryOnly = false, ?string $exactMethod = null, ?string $exactPath = null, ?Closure $summaryFilter = null): array
    {
        if ($offset < 0 || $limit < 1 || $limit > 100) {
            throw new InvalidArgumentException('Invalid API catalog pagination.');
        }
        $items = [];
        $total = 0;
        foreach ($spec['paths'] as $path => $definitions) {
            if (! is_string($path) || ! str_starts_with($path, '/') || ! is_array($definitions)) {
                continue;
            }
            foreach ($definitions as $method => $operation) {
                if (! is_string($method) || ! is_array($operation)
                    || ! preg_match('/^(get|head|options|post|put|patch|delete|[a-z][a-z0-9-]*)$/D', $method)
                    || str_starts_with($method, 'x-')
                    || in_array($method, ['parameters', 'servers', 'summary', 'description'], true)) {
                    continue;
                }
                if (($exactMethod !== null && strtoupper($method) !== $exactMethod)
                    || ($exactPath !== null && $path !== $exactPath)) {
                    continue;
                }
                $summary = (string) ($operation['summary'] ?? '');
                $operationId = (string) ($operation['operationId'] ?? '');
                $tags = array_values(array_filter((array) ($operation['tags'] ?? []), 'is_string'));
                if ($search !== null && $search !== ''
                    && stripos($path.' '.$method.' '.$summary.' '.$operationId.' '.implode(' ', $tags), $search) === false) {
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
                if ($summaryOnly) {
                    $items[] = $identity;

                    continue;
                }
                $parameterEntries = array_merge(
                    is_array($definitions['parameters'] ?? null) ? $definitions['parameters'] : [],
                    is_array($operation['parameters'] ?? null) ? $operation['parameters'] : [],
                );
                $parameters = [];
                foreach ($parameterEntries as $parameter) {
                    if (! is_array($parameter)) {
                        continue;
                    }
                    $resolved = $this->resolve($spec, $parameter);
                    $parameters[] = [
                        'name' => $resolved['name'] ?? null,
                        'in' => $resolved['in'] ?? null,
                        'required' => $resolved['required'] ?? false,
                        'schema' => $resolved['schema'] ?? null,
                    ];
                }
                $body = $this->resolve($spec, (array) ($operation['requestBody'] ?? []));
                if ($body === [] && isset($spec['swagger'])) {
                    $body = $this->swagger2RequestBody($spec, $operation, $parameterEntries);
                }
                if (is_array($body['content'] ?? null)) {
                    foreach ($body['content'] as $media => $definition) {
                        if (is_array($definition) && is_array($definition['schema'] ?? null)) {
                            $body['content'][$media]['schema'] = $this->resolve($spec, $definition['schema']);
                        }
                    }
                }
                $items[] = [
                    ...$identity,
                    'parameters' => $parameters,
                    'request_body' => $body !== [] ? [
                        'required' => $body['required'] ?? false,
                        'content' => $body['content'] ?? null,
                    ] : null,
                ];
            }
        }

        return [
            'operations' => $items,
            'next_offset' => $total > $offset + $limit ? $offset + $limit : null,
            'total' => $total,
        ];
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
            $entry = $this->resolve($spec, $entry);
            if (($entry['in'] ?? '') === 'body') {
                $body = $entry;
            } elseif (($entry['in'] ?? '') === 'formData' && is_string($entry['name'] ?? null)) {
                $name = $entry['name'];
                $isFile = ($entry['type'] ?? null) === 'file';
                $filePart = $filePart || $isFile;
                $formProperties[$name] = [
                    'type' => 'string',
                    ...($isFile ? ['format' => 'binary'] : (is_string($entry['type'] ?? null) ? ['type' => $entry['type']] : [])),
                    ...(! empty($entry['description']) ? ['description' => $entry['description']] : []),
                ];
                if ($entry['required'] ?? false) {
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
            'required' => $required !== [] || ($body['required'] ?? false),
            'content' => array_fill_keys($media, ['schema' => $schema]),
        ];
    }

    /** @param array<string,mixed> $spec
     * @param  array<string,mixed>  $entry
     * @return array<string,mixed>
     */
    private function resolve(array $spec, array $entry): array
    {
        $ref = $entry['$ref'] ?? null;
        if (! is_string($ref) || ! str_starts_with($ref, '#/')) {
            return $entry;
        }
        $parts = explode('/', substr($ref, 2));
        $value = $spec;
        foreach ($parts as $part) {
            $part = str_replace(['~1', '~0'], ['/', '~'], $part);
            if (! is_array($value) || ! array_key_exists($part, $value)) {
                return $entry;
            }
            $value = $value[$part];
        }

        return is_array($value) ? $value : $entry;
    }
}
