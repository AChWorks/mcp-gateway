<?php

namespace App\Infrastructure\Mcp;

use App\Application\Targets\RestApiOperations;
use Illuminate\Http\Request;
use Mcp\Schema\ToolAnnotations;
use Mcp\Server\Builder;

/** One stable executor for explicitly registered generic REST Targets. */
final readonly class RestMcpToolRegistrar
{
    public function __construct(private RestApiOperations $rest, private VerifiedMcpCaller $principal) {}

    public function register(Builder $builder, Request $request): void
    {
        $map = ['anyOf' => [['type' => 'object'], ['type' => 'array', 'maxItems' => 0]]];
        $pairs = ['type' => 'array', 'items' => ['type' => 'object', 'properties' => [
            'name' => ['type' => 'string'],
            'value' => ['type' => ['string', 'number', 'boolean', 'null']],
        ], 'required' => ['name', 'value'], 'additionalProperties' => false]];
        $builder->addTool(
            handler: fn (string $target_id, string $method, string $path, array $query = [],
                array $query_pairs = [], array $headers = [], array $cookies = [], ?array $parameters = null,
                ?string $body_json = null, ?string $body_text = null, ?string $body_base64 = null,
                ?string $content_type = null, ?string $accept = null, array $form_fields = [],
                ?array $form_pairs = null, array $form_files = []): array => $this->rest->execute(
                    $this->principal->user($request), $target_id, $method, $path,
                    compact('query', 'query_pairs', 'headers', 'cookies', 'parameters', 'body_json', 'body_text',
                        'body_base64', 'content_type', 'accept', 'form_fields', 'form_pairs', 'form_files')),
            name: 'rest-api-request',
            description: 'Execute an authorized HTTP request on one registered Generic REST Target. Use a relative path under the registered base, never a host or authentication override. Optional capabilities-discover and capability-detail can describe OpenAPI operations; use the exact template and parameters grouped by path/query/header/cookie for specification-assisted serialization. Without a catalog use an explicit path and query/query_pairs, headers and cookies. Choose one body representation: body_json, body_text, body_base64, form_fields/form_pairs, or multipart form_fields/form_files. Provider-side business effects can be destructive regardless of HTTP method; reconcile uncertain mutations before retry.',
            annotations: new ToolAnnotations(readOnlyHint: false, destructiveHint: true, openWorldHint: true),
            inputSchema: ['type' => 'object', 'properties' => [
                'target_id' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 64],
                'method' => ['type' => 'string', 'minLength' => 1],
                'path' => ['type' => 'string', 'minLength' => 1],
                'query' => $map, 'query_pairs' => $pairs,
                'headers' => $map,
                'cookies' => ['type' => 'array', 'items' => ['type' => 'object', 'properties' => [
                    'name' => ['type' => 'string'], 'value' => ['type' => 'string'],
                ], 'required' => ['name', 'value'], 'additionalProperties' => false]],
                'parameters' => ['type' => 'object'],
                'body_json' => ['type' => 'string'], 'body_text' => ['type' => 'string'],
                'body_base64' => ['type' => 'string'], 'content_type' => ['type' => 'string'],
                'accept' => ['type' => 'string'], 'form_fields' => $map, 'form_pairs' => $pairs,
                'form_files' => ['type' => 'array', 'items' => ['type' => 'object', 'properties' => [
                    'name' => ['type' => 'string'], 'filename' => ['type' => 'string'],
                    'content_base64' => ['type' => 'string'], 'content_type' => ['type' => 'string'],
                ], 'required' => ['name', 'filename', 'content_base64'], 'additionalProperties' => false]],
            ], 'required' => ['target_id', 'method', 'path'], 'additionalProperties' => false],
        );
    }
}
