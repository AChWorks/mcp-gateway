<?php

namespace Tests\Unit;

use App\Infrastructure\Http\Api\OpenApiDocumentReferences;
use App\Infrastructure\Http\Api\OpenApiDocumentRepresentation;
use App\Infrastructure\Http\Api\OpenApiOperationCatalog;
use InvalidArgumentException;
use Tests\TestCase;

final class OpenApiOperationCatalogTest extends TestCase
{
    public function test_openapi_yaml_and_json_discover_added_methods_without_server_tool_changes(): void
    {
        $yaml = <<<'YAML'
openapi: 3.0.3
info:
  title: Example API
  version: 1
paths:
  /domains:
    get:
      operationId: domains.list
      summary: List domains
      parameters:
        - $ref: '#/components/parameters/Page'
    post:
      operationId: domains.create
      summary: Create domain
  /new-service/v27/products/{id}:
    patch:
      operationId: new.products.update
      summary: Newly added path
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: string
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              properties:
                status:
                  type: string
components:
  parameters:
    Page:
      name: page
      in: query
      schema:
        type: integer
YAML;
        $catalog = new OpenApiOperationCatalog;
        $parsed = $catalog->parse($yaml);
        $first = $catalog->page($parsed, limit: 2);
        self::assertSame(3, $first['total']);
        self::assertSame(2, $first['next_offset']);
        self::assertSame('GET', $first['operations'][0]['method']);
        self::assertSame('page', $first['operations'][0]['parameters'][0]['name']);
        self::assertSame('POST', $first['operations'][1]['method']);

        $next = $catalog->page($parsed, offset: 2);
        self::assertSame('PATCH', $next['operations'][0]['method']);
        self::assertSame('/new-service/v27/products/{id}', $next['operations'][0]['path']);
        self::assertSame('status', array_key_first($next['operations'][0]['request_body']['content']['application/json']['schema']['properties']));
        self::assertNull($next['next_offset']);

        $filtered = $catalog->page($parsed, search: 'new.products.update');
        self::assertCount(1, $filtered['operations']);
        self::assertSame('PATCH', $filtered['operations'][0]['method']);

        $json = json_encode($parsed, JSON_THROW_ON_ERROR);
        self::assertSame($parsed, $catalog->parse($json));
    }

    public function test_json_descriptive_view_preserves_number_lexemes_and_container_shapes_without_changing_native_readiness(): void
    {
        $source = <<<'JSON'
{"openapi":"3.1.0","paths":{"/fixture":{"get":{"parameters":[{"name":"value","in":"query","schema":{"type":"integer","default":18446744073709551615,"minimum":0.123456789012345678901,"enum":[3,1.25,"18446744073709551615"],"examples":[{},[],{"0":"zero","1":{}}]}},{"name":"empty","in":"query","schema":{}}],"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Empty"}},"text/plain":{}}}}}},"components":{"schemas":{"Empty":{}}}}
JSON;
        $reader = new OpenApiOperationCatalog;
        $native = $reader->parse($source);
        $representation = $reader->describe($source, $native);
        $page = $reader->page($representation->value, withProjection: true, includeWireMetadata: true);
        $original = $reader->page($native, withProjection: true, includeWireMetadata: true);
        self::assertSame($original['catalog_projection'], $page['catalog_projection']);
        self::assertSame($original['definition_projections'][0], array_diff_key($page['definition_projections'][0], ['representation' => true]));
        self::assertTrue($page['definition_projections'][0]['complete']);
        self::assertSame(['numeric_precision_loss_detected' => true], $representation->evidence);
        $wire = json_decode(json_encode($page, JSON_THROW_ON_ERROR), false, 512, JSON_THROW_ON_ERROR);
        $schema = $wire->operations[0]->parameters[0]->schema;
        self::assertSame('18446744073709551615', $schema->default);
        self::assertSame('0.123456789012345678901', $schema->minimum);
        self::assertSame([3, 1.25, '18446744073709551615'], $schema->enum);
        self::assertInstanceOf(\stdClass::class, $schema->examples[0]);
        self::assertSame([], $schema->examples[1]);
        self::assertSame('zero', $schema->examples[2]->{'0'});
        self::assertInstanceOf(\stdClass::class, $schema->examples[2]->{'1'});
        self::assertInstanceOf(\stdClass::class, $wire->operations[0]->parameters[1]->schema);
        self::assertInstanceOf(\stdClass::class, $wire->operations[0]->request_body->content->{'application/json'}->schema);
        self::assertInstanceOf(\stdClass::class, $wire->operations[0]->request_body->content->{'text/plain'});
        self::assertSame(['numeric_values_as_strings' => true, 'numeric_paths' => [
            ['parameters', 0, 'schema', 'default'], ['parameters', 0, 'schema', 'minimum'],
        ]], $page['definition_projections'][0]['representation']);
    }

    public function test_yaml_descriptive_view_preserves_map_shape_using_native_parser_option(): void
    {
        $source = <<<'YAML'
openapi: 3.1.0
paths:
  /fixture:
    get:
      parameters:
        - name: filter
          in: query
          schema:
            default: {}
            examples: [[], {}, {0: value}, 0.123456789012345678901, 18446744073709551615, "18446744073709551615"]
YAML;
        $reader = new OpenApiOperationCatalog;
        $native = $reader->parse($source);
        $representation = $reader->describe($source, $native);
        self::assertSame(['yaml_scalar_fidelity_unverified' => true], $representation->evidence);
        self::assertSame($native, OpenApiDocumentRepresentation::native($representation->value));
        $page = $reader->page($representation->value, withProjection: true);
        $schema = json_decode(json_encode($page, JSON_THROW_ON_ERROR))->operations[0]->parameters[0]->schema;
        self::assertTrue($page['definition_projections'][0]['complete']);
        self::assertInstanceOf(\stdClass::class, $schema->default);
        self::assertSame([], $schema->examples[0]);
        self::assertInstanceOf(\stdClass::class, $schema->examples[1]);
        self::assertSame('value', $schema->examples[2]->{'0'});
        // Retain the supported YAML parser's native scalars. Neither a
        // rounded number nor an unverified numeric-looking string is exact evidence.
        self::assertSame($native['paths']['/fixture']['get']['parameters'][0]['schema']['examples'][3], $schema->examples[3]);
        self::assertSame($native['paths']['/fixture']['get']['parameters'][0]['schema']['examples'][4], $schema->examples[4]);
        self::assertSame('18446744073709551615', $schema->examples[5]);
        self::assertArrayNotHasKey('representation', $page['definition_projections'][0]);
    }

    public function test_array_root_json_describes_exact_numbers_without_reinterpreting_native_yaml_scalars(): void
    {
        $source = '[{"default":0.123456789012345678901,"examples":[18446744073709551615,-0,"18446744073709551615",{},[],{"0":0.123456789012345678901}]}]';
        $reader = new OpenApiOperationCatalog;
        $native = $reader->parseDocument($source);
        self::assertSame('18446744073709551615', $native[0]['examples'][0]);
        self::assertSame('-0', $native[0]['examples'][1]);

        $representation = $reader->describe($source, $native);
        self::assertSame(['numeric_precision_loss_detected' => true], $representation->evidence);
        self::assertSame($native, OpenApiDocumentRepresentation::native($representation->value));
        $paths = [];
        $projected = OpenApiDocumentRepresentation::project($representation->value, $paths);
        self::assertSame('0.123456789012345678901', $projected[0]['default']);
        self::assertSame(['18446744073709551615', '-0', '18446744073709551615'], array_slice($projected[0]['examples'], 0, 3));
        self::assertInstanceOf(\stdClass::class, $projected[0]['examples'][3]);
        self::assertSame([], $projected[0]['examples'][4]);
        self::assertSame('0.123456789012345678901', $projected[0]['examples'][5]->{'0'});
        self::assertSame([[0, 'default'], [0, 'examples', 0], [0, 'examples', 1], [0, 'examples', 5, '0']], $paths);
    }

    public function test_yaml_flow_sequence_retains_native_scalar_and_map_shape(): void
    {
        $source = '[{default: 0.125, examples: [{}, [], {0: value}]}]';
        $reader = new OpenApiOperationCatalog;
        $native = $reader->parseDocument($source);
        $representation = $reader->describe($source, $native);
        self::assertSame(['yaml_scalar_fidelity_unverified' => true], $representation->evidence);
        self::assertSame($native, OpenApiDocumentRepresentation::native($representation->value));
        $paths = [];
        $projected = OpenApiDocumentRepresentation::project($representation->value, $paths);
        self::assertSame([], $paths);
        self::assertSame(0.125, $projected[0]['default']);
        self::assertInstanceOf(\stdClass::class, $projected[0]['examples'][0]);
        self::assertSame([], $projected[0]['examples'][1]);
        self::assertSame('value', $projected[0]['examples'][2]->{'0'});
    }

    public function test_array_root_schema_references_resolve_json_and_yaml_without_changing_native_definitions(): void
    {
        $reader = new OpenApiOperationCatalog;
        $root = ['openapi' => '3.1.0', 'paths' => [
            '/items' => ['get' => ['parameters' => [
                ['name' => 'json', 'in' => 'query', 'schema' => ['$ref' => 'json#/0']],
                ['name' => 'yaml', 'in' => 'query', 'schema' => ['$ref' => 'yaml#/0']],
            ]]],
        ]];
        $documents = [
            'https://spec.example.test/json' => '[{"type":"number","default":0.123456789012345678901,"examples":[{},[]]}]',
            'https://spec.example.test/yaml' => '[{type: number, default: 0.125, examples: [{}, []]}]',
        ];
        $graph = new OpenApiDocumentReferences('https://spec.example.test/api.json', $root,
            fn (string $uri): mixed => $reader->describe($documents[$uri], $reader->parseDocument($documents[$uri])));
        $page = $reader->page($graph->root(), withProjection: true, includeWireMetadata: true, references: $graph);
        self::assertTrue($page['catalog_projection']['complete']);
        self::assertTrue($page['definition_projections'][0]['complete']);
        $json = 'https://spec.example.test/json#/0';
        $yaml = 'https://spec.example.test/yaml#/0';
        self::assertSame(['affected_documents' => 2, 'numeric_precision_loss_detected' => 1, 'yaml_scalar_fidelity_unverified' => 1], $page['document_representation']['references']);
        self::assertSame([[$json, 'default']], $page['document_representation']['resolved_references']['numeric_paths']);
        self::assertSame('0.123456789012345678901', $page['resolved_references'][$json]['default']);
        self::assertSame(0.125, $page['resolved_references'][$yaml]['default']);
        foreach ([$json, $yaml] as $key) {
            self::assertInstanceOf(\stdClass::class, $page['resolved_references'][$key]['examples'][0]);
            self::assertSame([], $page['resolved_references'][$key]['examples'][1]);
        }
        $nativeGraph = new OpenApiDocumentReferences('https://spec.example.test/api.json', $root,
            fn (string $uri): mixed => $reader->parseDocument($documents[$uri]));
        $nativePage = $reader->page($nativeGraph->root(), withProjection: true, includeWireMetadata: true, references: $nativeGraph);
        self::assertSame($nativePage['definition_projections'], $page['definition_projections']);
        self::assertSame($nativePage['operations'], $page['operations']);
        self::assertSame(0.12345678901234568, $nativePage['resolved_references'][$json]['default']);
        self::assertArrayNotHasKey('document_representation', $nativePage);
    }

    public function test_array_root_format_depth_failure_keeps_available_map_shape_and_evidence(): void
    {
        $source = '[[[{}]]]';
        $reader = new OpenApiOperationCatalog;
        $native = $reader->parseDocument($source);
        // Exercise the recognition boundary independently of the YAML
        // parser's own (version-dependent) native nesting boundary.
        $representation = OpenApiDocumentRepresentation::fromParsed($source, $native, false, 3);
        self::assertSame(['yaml_scalar_fidelity_unverified' => true, 'inspection_incomplete' => true], $representation->evidence);
        self::assertInstanceOf(\stdClass::class, $representation->value[0][0][0]);
        self::assertSame($native, OpenApiDocumentRepresentation::native($representation->value));
    }

    public function test_document_duplicate_member_evidence_does_not_change_native_selected_metadata(): void
    {
        $source = '{"openapi":"3.1.0","paths":{"/fixture":{"get":{"parameters":[{"name":"value","in":"query","schema":{"example":1,"example":2}}]}}}}';
        $reader = new OpenApiOperationCatalog;
        $native = $reader->parse($source);
        $representation = $reader->describe($source, $native);
        self::assertSame(['duplicate_members_omitted' => true], $representation->evidence);
        self::assertSame($reader->page($native, withProjection: true), $reader->page($representation->value, withProjection: true));
    }

    public function test_openapi3_multipart_schema_references_expose_actual_field_names(): void
    {
        $source = <<<'YAML'
openapi: 3.0.0
paths:
  /domains/{domain}/dns-records/import:
    post:
      requestBody:
        content:
          multipart/form-data:
            schema:
              $ref: '#/components/schemas/DnsRecordImport'
components:
  schemas:
    DnsRecordImport:
      type: object
      properties:
        f_zone_file:
          type: string
          format: binary
YAML;
        $catalog = new OpenApiOperationCatalog;
        $operation = $catalog->page($catalog->parse($source))['operations'][0];
        self::assertSame('binary',
            $operation['request_body']['content']['multipart/form-data']['schema']['properties']['f_zone_file']['format']);
    }

    public function test_swagger2_body_and_form_data_are_exposed_without_endpoint_registrations(): void
    {
        $schema = <<<'JSON'
{
  "swagger": "2.0",
  "consumes": ["application/json"],
  "paths": {
    "/videos/{video}/audio-tracks": {
      "post": {
        "consumes": ["multipart/form-data"],
        "parameters": [
          {"$ref": "#/parameters/Video"},
          {"name": "lang", "in": "formData", "type": "string", "required": true},
          {"name": "audio_track", "in": "formData", "type": "file", "required": true}
        ]
      }
    },
    "/tags": {
      "post": {
        "consumes": ["application/x-www-form-urlencoded"],
        "parameters": [{"name": "title", "in": "formData", "type": "string", "required": true}]
      }
    },
    "/servers": {
      "post": {"parameters": [{"name": "payload", "in": "body", "required": true,
        "schema": {"$ref": "#/definitions/Server"}}]}
    }
  },
  "parameters": {"Video": {"name": "video", "in": "path", "required": true, "type": "string"}},
  "definitions": {"Server": {"type": "object"}}
}
JSON;
        $catalog = (new OpenApiOperationCatalog)->page((new OpenApiOperationCatalog)->parse($schema));
        self::assertSame(3, $catalog['total']);
        self::assertSame('video', $catalog['operations'][0]['parameters'][0]['name']);
        $upload = $catalog['operations'][0]['request_body'];
        self::assertTrue($upload['required']);
        self::assertSame('binary', $upload['content']['multipart/form-data']['schema']['properties']['audio_track']['format']);
        self::assertSame(['lang', 'audio_track'], $upload['content']['multipart/form-data']['schema']['required']);
        self::assertArrayHasKey('application/x-www-form-urlencoded', $catalog['operations'][1]['request_body']['content']);
        self::assertSame('object', $catalog['operations'][2]['request_body']['content']['application/json']['schema']['type']);
    }

    public function test_large_catalog_pagination_preserves_filtered_order_counts_and_resolved_schemas(): void
    {
        $catalog = new OpenApiOperationCatalog;
        $spec = [
            'openapi' => '3.1.0',
            'paths' => [],
            'components' => [
                'schemas' => ['Payload' => ['type' => 'object', 'properties' => ['value' => ['type' => 'string']]]],
                'parameters' => ['Tenant' => ['name' => 'tenant', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'string']]],
            ],
        ];
        $expected = [];
        for ($i = 0; $i < 137; $i++) {
            $path = '/items/'.$i.'/{tenant}';
            $spec['paths'][$path] = [
                'parameters' => [['$ref' => '#/components/parameters/Tenant']],
                'get' => ['operationId' => 'read.'.$i, 'summary' => 'Read item '.$i, 'tags' => ['read']],
                'post' => [
                    'operationId' => 'write.'.$i, 'summary' => 'Write item '.$i,
                    'tags' => [$i % 2 === 0 ? 'selected' : 'other'],
                    'requestBody' => ['required' => true, 'content' => ['application/json' => ['schema' => ['$ref' => '#/components/schemas/Payload']]]],
                ],
            ];
            if ($i % 2 === 0) {
                $expected[] = 'write.'.$i;
            }
        }
        $seen = [];
        $offset = 0;
        do {
            $page = $catalog->page($spec, $offset, 11, 'selected');
            self::assertSame(count($expected), $page['total']);
            foreach ($page['operations'] as $entry) {
                $seen[] = $entry['operation_id'];
                self::assertSame('POST', $entry['method']);
                self::assertSame('tenant', $entry['parameters'][0]['name']);
                self::assertSame(['type' => 'string'], $entry['request_body']['content']['application/json']['schema']['properties']['value']);
            }
            $offset = $page['next_offset'];
        } while ($offset !== null);
        self::assertSame($expected, $seen);
        self::assertSame([
            'operations' => [], 'next_offset' => null, 'total' => count($expected),
        ], $catalog->page($spec, 100, 20, 'selected'));
        self::assertSame([
            'operations' => [], 'next_offset' => null, 'total' => 0,
        ], $catalog->page($spec, search: 'not-present'));

        $boundary = $catalog->page($spec, 1, 2);
        self::assertSame(274, $boundary['total']);
        self::assertSame(['write.0', 'read.1'], array_column($boundary['operations'], 'operation_id'));
        self::assertSame(3, $boundary['next_offset']);
    }

    public function test_summary_and_exact_detail_at_catalog_scale(): void
    {
        $catalog = new OpenApiOperationCatalog;
        foreach ([100, 1000, 5000] as $size) {
            $paths = [];
            for ($i = 0; $i < $size; $i++) {
                $paths['/items/'.$i] = ['get' => ['operationId' => 'item.'.$i, 'parameters' => [['name' => 'filter', 'in' => 'query', 'schema' => ['type' => 'string']]]]];
            }
            $spec = ['openapi' => '3.1.0', 'paths' => $paths];
            $last = $catalog->page($spec, $size - 10, 10, summaryOnly: true);
            self::assertSame($size, $last['total']);
            self::assertNull($last['next_offset']);
            self::assertCount(10, $last['operations']);
            self::assertArrayNotHasKey('parameters', $last['operations'][0]);
            $summary = $last['operations'][9];
            $exact = $catalog->page($spec, exactMethod: $summary['method'], exactPath: $summary['path']);
            self::assertSame(1, $exact['total']);
            self::assertSame($summary, array_intersect_key($exact['operations'][0], $summary));
            self::assertSame('filter', $exact['operations'][0]['parameters'][0]['name']);
        }
    }

    public function test_vendor_extensions_are_not_catalog_paths_or_operations(): void
    {
        $catalog = new OpenApiOperationCatalog;
        $spec = ['openapi' => '3.1.0', 'paths' => [
            'x-extra' => ['get' => ['operationId' => 'not-a-path']],
            '/items' => [
                'x-extra' => ['operationId' => 'not-an-operation'],
                'get' => ['operationId' => 'list'],
                'propfind' => ['operationId' => 'custom'],
            ],
        ]];
        $page = $catalog->page($spec);
        self::assertSame(['list', 'custom'], array_column($page['operations'], 'operation_id'));
        self::assertSame(['GET', 'PROPFIND'], array_column($page['operations'], 'method'));
        self::assertSame(2, $page['total']);
        self::assertSame(0, $catalog->page($spec, exactMethod: 'X-EXTRA', exactPath: '/items')['total']);
    }

    public function test_reference_projection_distinguishes_path_coverage_from_definition_quality(): void
    {
        $reader = new OpenApiOperationCatalog;
        $spec = [
            'openapi' => '3.1.0',
            'paths' => [
                '/aliased/{id}' => ['$ref' => '#/components/pathItems/Alias'],
                '/external' => ['$ref' => 'https://unreachable.example.test/other.yaml#/paths/~1hidden'],
                '/mixed' => ['$ref' => '#/components/pathItems/Missing', 'get' => ['operationId' => 'known.inline']],
                '/bad-parameter' => ['get' => ['operationId' => 'bad.param', 'parameters' => [['$ref' => '#/components/parameters/Missing']]]],
                '/bad-body' => ['post' => ['operationId' => 'bad.body', 'requestBody' => ['$ref' => 'other.yaml#/Body']]],
                '/bad-schema' => ['post' => ['operationId' => 'bad.schema', 'requestBody' => ['content' => ['application/json' => ['schema' => [
                    'type' => 'object', 'properties' => ['value' => ['$ref' => '#/components/schemas/Missing']],
                ]]]]]],
                '/cycle' => ['$ref' => '#/components/pathItems/Cycle'],
                '/conflict' => ['$ref' => '#/components/pathItems/Conflict', 'get' => ['operationId' => 'local.get']],
            ],
            'components' => [
                'pathItems' => [
                    'Alias' => ['$ref' => '#/components/pathItems/Item~1with~0escape'],
                    'Item/with~escape' => ['parameters' => [['$ref' => '#/components/parameters/Alias']],
                        'post' => ['operationId' => 'aliased', 'requestBody' => ['$ref' => '#/components/requestBodies/Node']]],
                    'Cycle' => ['$ref' => '#/components/pathItems/Cycle'],
                    'Conflict' => ['get' => ['operationId' => 'reference.get'], 'post' => ['operationId' => 'reference.post']],
                ],
                'parameters' => [
                    'Alias' => ['$ref' => '#/components/parameters/Id'],
                    'Id' => ['name' => 'id', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'string']],
                ],
                'requestBodies' => ['Node' => ['required' => true, 'content' => ['application/json' => ['schema' => ['$ref' => '#/components/schemas/Node']]]]],
                'schemas' => ['Node' => ['type' => 'object', 'properties' => [
                    'next' => ['$ref' => '#/components/schemas/Node'],
                    'closed' => ['$ref' => '#/components/schemas/Closed'],
                    'data' => ['type' => 'object', 'example' => ['$ref' => 'not-a-schema-reference']],
                ]], 'Closed' => false],
            ],
        ];
        $summary = $reader->page($spec, summaryOnly: true, withProjection: true);
        self::assertSame(['aliased', 'known.inline', 'bad.param', 'bad.body', 'bad.schema', 'local.get', 'reference.post'],
            array_values(array_unique(array_column($summary['operations'], 'operation_id'))));
        self::assertFalse($summary['catalog_projection']['complete']);
        self::assertSame(['unresolved_path_item' => 3, 'conflicting_path_item' => 1], $summary['catalog_projection']['issues']);
        $byId = array_combine(array_column($summary['operations'], 'operation_id'), $summary['definition_projections']);
        self::assertNull($byId['aliased']['complete']);
        self::assertFalse($byId['aliased']['schema_inspected']);
        self::assertFalse($byId['known.inline']['complete']);
        self::assertSame(['unresolved_parameter'], $byId['bad.param']['issues']);
        self::assertSame(['unresolved_request_body'], $byId['bad.body']['issues']);
        self::assertNull($byId['bad.schema']['complete']);
        self::assertFalse($byId['local.get']['complete']);
        foreach ($summary['operations'] as $item) {
            self::assertArrayNotHasKey('parameters', $item);
            self::assertArrayNotHasKey('request_body', $item);
        }

        $exact = $reader->page($spec, exactMethod: 'POST', exactPath: '/aliased/{id}', withProjection: true);
        self::assertSame(1, $exact['total']);
        self::assertFalse($exact['catalog_projection']['complete']);
        self::assertTrue($exact['definition_projections'][0]['complete']);
        self::assertTrue($exact['definition_projections'][0]['schema_inspected']);
        self::assertSame('id', $exact['operations'][0]['parameters'][0]['name']);
        self::assertSame($spec['components']['schemas']['Node'], $exact['operations'][0]['request_body']['content']['application/json']['schema']);
        self::assertSame($reader->page($spec, exactMethod: 'POST', exactPath: '/aliased/{id}')['operations'], $exact['operations']);
        foreach (['/bad-parameter' => 'GET', '/bad-body' => 'POST', '/bad-schema' => 'POST', '/mixed' => 'GET'] as $path => $method) {
            $partial = $reader->page($spec, exactMethod: $method, exactPath: $path, withProjection: true);
            self::assertSame(1, $partial['total']);
            self::assertFalse($partial['definition_projections'][0]['complete']);
        }
        $missing = $reader->page($spec, exactPath: '/external', withProjection: true);
        self::assertSame([], $missing['operations']);
        self::assertFalse($missing['catalog_projection']['complete']);
    }

    public function test_swagger_local_path_and_body_references_preserve_native_definition(): void
    {
        $spec = ['swagger' => '2.0', 'paths' => [
            '/source' => ['post' => ['operationId' => 'write', 'parameters' => [['$ref' => '#/parameters/Body']]]],
            '/alias' => ['$ref' => '#/paths/~1source'],
            '/broken' => ['$ref' => 'other.json#/paths/~1unknown'],
            '/partial' => ['post' => ['parameters' => [['$ref' => '#/parameters/Missing']]]],
        ], 'parameters' => ['Body' => ['name' => 'payload', 'in' => 'body', 'required' => true, 'schema' => ['$ref' => '#/definitions/Item']]],
            'definitions' => ['Item' => ['type' => 'object', 'properties' => ['parent' => ['$ref' => '#/definitions/Item']]]]];
        $reader = new OpenApiOperationCatalog;
        $page = $reader->page($spec, withProjection: true);
        self::assertSame(['/source', '/alias', '/partial'], array_column($page['operations'], 'path'));
        self::assertFalse($page['catalog_projection']['complete']);
        self::assertSame([true, true, false], array_column($page['definition_projections'], 'complete'));
        self::assertSame($spec['definitions']['Item'], $page['operations'][1]['request_body']['content']['application/json']['schema']);
        self::assertSame($reader->page($spec, exactMethod: 'POST', exactPath: '/alias')['operations'][0], $page['operations'][1]);
    }

    public function test_operation_parameter_overrides_path_parameter_and_wire_metadata_is_opt_in(): void
    {
        $spec = [
            'openapi' => '3.1.2',
            'paths' => ['/items' => [
                'parameters' => [['name' => 'tag', 'in' => 'query', 'style' => 'form', 'explode' => true, 'schema' => ['type' => 'array']]],
                'get' => ['parameters' => [['name' => 'tag', 'in' => 'query', 'style' => 'form', 'explode' => false, 'schema' => ['type' => 'array']]]],
            ]],
        ];
        $catalog = new OpenApiOperationCatalog;
        $native = $catalog->page($spec, withProjection: true);
        self::assertSame([['name' => 'tag', 'in' => 'query', 'required' => false, 'schema' => ['type' => 'array']]], $native['operations'][0]['parameters']);
        $rich = $catalog->page($spec, withProjection: true, includeWireMetadata: true);
        self::assertCount(1, $rich['operations'][0]['parameters']);
        self::assertFalse($rich['operations'][0]['parameters'][0]['explode']);
        self::assertSame('form', $rich['operations'][0]['parameters'][0]['style']);
        self::assertSame('3.1.2', $rich['operations'][0]['specification_version']);
        self::assertTrue($rich['definition_projections'][0]['complete']);
        $spec['paths']['/items']['get']['parameters'][] = $spec['paths']['/items']['get']['parameters'][0];
        self::assertSame(['duplicate_parameter'], $catalog->page($spec, withProjection: true)['definition_projections'][0]['issues']);
    }

    public function test_catalog_rebases_only_selected_inline_definitions_and_preserves_path_reference_conflicts(): void
    {
        $reader = new OpenApiOperationCatalog;
        $parameter = ['name' => 'q', 'in' => 'query', 'schema' => ['$ref' => 'types.json#/Text']];
        $operation = ['operationId' => 'read', 'parameters' => [$parameter]];
        $root = ['openapi' => '3.1.0', 'paths' => [
            '/first' => ['get' => $operation],
            '/external' => ['$ref' => 'paths/second.json', 'get' => $operation],
            '/last' => ['get' => ['operationId' => 'last', 'parameters' => [['$ref' => 'never-needed.json']]]],
        ]];
        $loaded = [];
        $graph = new OpenApiDocumentReferences('https://spec.example.test/api.json', $root,
            function (string $uri) use (&$loaded, $operation): mixed {
                $loaded[] = $uri;

                return match ($uri) {
                    'https://spec.example.test/paths/second.json' => [
                        // Normalization must precede comparison of inline
                        // siblings and externally sourced Path Items.
                        'get' => array_replace($operation, ['parameters' => [
                            ['name' => 'q', 'in' => 'query', 'schema' => ['$ref' => '../types.json#/Text']],
                        ]]),
                    ],
                    'https://spec.example.test/types.json' => ['Text' => ['type' => 'string']],
                    default => null,
                };
            });
        self::assertSame($root, $graph->root(), 'Reading the catalog root must not copy every nested schema.');
        $page = $reader->page($graph->root(), limit: 1, withProjection: true, includeWireMetadata: true, references: $graph);
        self::assertSame(3, $page['total']);
        self::assertSame(1, $page['next_offset']);
        self::assertTrue($page['catalog_projection']['complete']);
        self::assertTrue($page['definition_projections'][0]['complete']);
        self::assertSame(['$ref' => 'https://spec.example.test/types.json#/Text'], $page['operations'][0]['parameters'][0]['schema']);
        self::assertSame(['type' => 'string'], $page['resolved_references']['https://spec.example.test/types.json#/Text']);
        self::assertEqualsCanonicalizing([
            'https://spec.example.test/types.json', 'https://spec.example.test/paths/second.json',
        ], $loaded);
        $last = $reader->page($graph->root(), exactPath: '/last', withProjection: true, includeWireMetadata: true, references: $graph);
        self::assertSame(1, $last['total']);
        self::assertFalse($last['definition_projections'][0]['complete']);
        self::assertContains('https://spec.example.test/never-needed.json', $loaded);
    }

    public function test_external_schema_rebasing_respects_instance_names_and_partial_dialects(): void
    {
        $reader = new OpenApiOperationCatalog;
        $root = ['openapi' => '3.2.0', 'paths' => [
            '/items' => ['post' => ['requestBody' => ['content' => ['application/json' => [
                'schema' => ['$ref' => 'models/item.json'],
            ]]]]],
        ]];
        $names = ['default', 'example', 'examples', 'x-custom', '$id', '$ref', 'properties'];
        $property = ['$ref' => '../types.json#/Text'];
        $model = ['type' => 'object', 'properties' => array_fill_keys($names, $property),
            'default' => ['$ref' => 'instance-data'], 'examples' => [['$ref' => 'instance-example']]];
        $documents = [
            'https://spec.example.test/models/item.json' => $model,
            'https://spec.example.test/types.json' => ['Text' => ['type' => 'string']],
        ];
        $graph = new OpenApiDocumentReferences('https://spec.example.test/api.json', $root,
            fn (string $uri): mixed => $documents[$uri] ?? null);
        $page = $reader->page($graph->root(), withProjection: true, includeWireMetadata: true, references: $graph);
        self::assertTrue($page['definition_projections'][0]['complete']);
        $schema = $page['operations'][0]['request_body']['content']['application/json']['schema'];
        foreach ($names as $name) {
            self::assertSame(['$ref' => 'https://spec.example.test/types.json#/Text'], $schema['properties'][$name]);
        }
        self::assertSame($model['default'], $schema['default']);
        self::assertSame($model['examples'], $schema['examples']);
        self::assertSame(['type' => 'string'], $page['resolved_references']['https://spec.example.test/types.json#/Text']);
        $root['jsonSchemaDialect'] = 'https://schemas.example.test/custom';
        $graph = new OpenApiDocumentReferences('https://spec.example.test/api.json', $root,
            fn (string $uri): mixed => $documents[$uri] ?? null);
        $page = $reader->page($graph->root(), withProjection: true, includeWireMetadata: true, references: $graph);
        self::assertFalse($page['catalog_projection']['complete']);
        self::assertSame(['unsupported_schema_dialect'], $page['definition_projections'][0]['issues']);
        unset($root['jsonSchemaDialect']);
        $documents['https://spec.example.test/models/item.json']['$schema'] = 'https://schemas.example.test/custom';
        $graph = new OpenApiDocumentReferences('https://spec.example.test/api.json', $root,
            fn (string $uri): mixed => $documents[$uri] ?? null);
        self::assertFalse($reader->page($graph->root(), withProjection: true, includeWireMetadata: true, references: $graph)['definition_projections'][0]['complete']);
    }

    public function test_query_root_and_nested_reference_identity_remain_source_relative(): void
    {
        $url = 'https://spec.example.test/catalog/api.php?command=openapi';
        $root = ['openapi' => '3.1.0', 'paths' => [
            '/valid' => ['get' => ['parameters' => [
                ['$ref' => '#/components/parameters/Root'],
                ['$ref' => 'nested/params.json#/Alias'],
                ['$ref' => 'nested/params.json#/RootAlias'],
            ]]],
            '/rejected' => ['get' => ['parameters' => [
                ['$ref' => 'nested/params.json#/Rejected'],
            ]]],
        ], 'components' => ['parameters' => [
            'Root' => ['name' => 'root', 'in' => 'query', 'schema' => ['type' => 'string']],
            'Other' => ['name' => 'other', 'in' => 'query', 'schema' => ['type' => 'integer']],
        ]]];
        $documents = [
            'https://spec.example.test/catalog/nested/params.json' => [
                'Alias' => ['$ref' => '#/Parameter'],
                'Parameter' => ['name' => 'nested', 'in' => 'query', 'schema' => ['$ref' => '../types.json#/Text']],
                'RootAlias' => ['$ref' => '../api.php?command=openapi#/components/parameters/Other'],
                'Rejected' => ['$ref' => 'api.php?command=openapi#/components/parameters/Root'],
            ],
            'https://spec.example.test/catalog/types.json' => ['Text' => ['type' => 'string']],
        ];
        $loaded = [];
        $graph = new OpenApiDocumentReferences($url, $root, function (string $uri) use ($documents, &$loaded): mixed {
            $loaded[] = $uri;

            return $documents[$uri] ?? null;
        });
        $page = (new OpenApiOperationCatalog)->page($graph->root(), withProjection: true, includeWireMetadata: true, references: $graph);
        self::assertTrue($page['definition_projections'][0]['complete']);
        self::assertSame(['root', 'nested', 'other'], array_column($page['operations'][0]['parameters'], 'name'));
        self::assertFalse($page['definition_projections'][1]['complete']);
        self::assertSame(['unresolved_parameter'], $page['definition_projections'][1]['issues']);
        self::assertNull($page['operations'][1]['parameters'][0]['name']);
        self::assertArrayHasKey('#/components/parameters/Root', $page['resolved_references']);
        self::assertArrayHasKey('https://spec.example.test/catalog/types.json#/Text', $page['resolved_references']);
        self::assertStringNotContainsString('command=openapi', json_encode($page, JSON_THROW_ON_ERROR));
        self::assertSame(array_keys($documents), $loaded);
    }

    public function test_explicit_empty_reference_query_does_not_inherit_the_registered_query(): void
    {
        $root = ['openapi' => '3.1.0', 'paths' => [
            '/items' => ['get' => ['parameters' => [['$ref' => '?#/Parameter']]]],
        ], 'Parameter' => ['name' => 'root', 'in' => 'query', 'schema' => ['type' => 'string']]];
        $url = 'https://spec.example.test/catalog/api.php';
        $loaded = [];
        $graph = new OpenApiDocumentReferences($url.'?command=openapi', $root, function (string $uri) use ($url, &$loaded): mixed {
            $loaded[] = $uri;

            return $uri === $url ? ['Parameter' => ['name' => 'other', 'in' => 'query', 'schema' => ['type' => 'integer']]] : null;
        });
        $page = (new OpenApiOperationCatalog)->page($graph->root(), withProjection: true, includeWireMetadata: true, references: $graph);
        self::assertTrue($page['definition_projections'][0]['complete']);
        self::assertSame('other', $page['operations'][0]['parameters'][0]['name']);
        self::assertSame([$url], $loaded);
        self::assertArrayHasKey($url.'#/Parameter', $page['resolved_references']);
    }

    public function test_malformed_documents_rejected_and_search_results_are_data_only(): void
    {
        $catalog = new OpenApiOperationCatalog;
        foreach (['', 'not yaml', '{', '{"openapi":"3.0","paths":"not object"}'] as $text) {
            try {
                $catalog->parse($text);
                self::fail('Invalid description was accepted.');
            } catch (InvalidArgumentException) {
                // A malformed provider spec never becomes executable code.
            }
        }
        $parsed = $catalog->parse('{"openapi":"3.1.0","paths":{"/future":{"get":{"summary":"NEW"}}}}');
        self::assertSame('GET', $catalog->page($parsed)['operations'][0]['method']);
        $this->expectException(InvalidArgumentException::class);
        $catalog->page($parsed, limit: 101);
    }
}
