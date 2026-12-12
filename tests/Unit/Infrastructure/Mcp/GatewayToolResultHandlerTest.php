<?php

namespace Tests\Unit\Infrastructure\Mcp;

use App\Infrastructure\Http\Api\OpenApiOperationCatalog;
use App\Infrastructure\Mcp\GatewayToolResultHandler;
use Mcp\Capability\Registry;
use Mcp\Capability\Registry\ReferenceHandler;
use Mcp\Exception\ToolCallException;
use Mcp\Schema\Content\ImageContent;
use Mcp\Schema\Content\TextContent;
use Mcp\Schema\JsonRpc\Response;
use Mcp\Schema\Request\CallToolRequest;
use Mcp\Schema\Result\CallToolResult;
use Mcp\Schema\Tool;
use Mcp\Server\Handler\Request\CallToolHandler;
use Mcp\Server\Session\InMemorySessionStore;
use Mcp\Server\Session\Session;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class GatewayToolResultHandlerTest extends TestCase
{
    public static function protocols(): array
    {
        return [['2025-11-25'], ['2026-07-28']];
    }

    #[DataProvider('protocols')]
    public function test_full_object_mirror_preserves_every_value_and_only_removes_formatting(string $protocol): void
    {
        $providerText = "{\n    \"value\": \"\\u1234\"\n}\n";
        $envelope = [
            'ok' => false, 'outcome' => 'unknown', 'retry_safe' => false,
            'correlation_id' => 'fixture-1', 'error' => 'downstream_tool_error',
            'projection' => ['complete' => false, 'redacted_values' => 1],
            'result' => ['isError' => true, 'content' => [
                ['type' => 'text', 'text' => $providerText],
                ['type' => 'image', 'data' => 'AAECAw==', 'mimeType' => 'image/png'],
                ['type' => 'audio', 'data' => 'AAECAw==', 'mimeType' => 'audio/wav'],
                ['type' => 'resource_link', 'uri' => 'https://example.test/fixture'],
            ], 'structuredContent' => (object) ['0' => 'different', 'object' => (object) [], 'list' => [],
                'integer' => PHP_INT_MAX, 'number' => 1.25, 'null' => null, 'bool' => false, 'empty' => '',
                'unicode' => 'سلام 🌍', 'redacted' => '[redacted]'], '_meta' => ['retained' => true]],
        ];
        [$baseline, $candidate] = $this->compare(static fn () => $envelope, $protocol);
        self::assertFalse($candidate->isError);
        self::assertSame($baseline->isError, $candidate->isError);
        self::assertSame($baseline->structuredContent, $candidate->structuredContent);
        self::assertSame($baseline->meta, $candidate->meta);
        self::assertCount(1, $candidate->content);
        self::assertInstanceOf(TextContent::class, $candidate->content[0]);
        self::assertSame(json_encode($envelope, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR), $candidate->content[0]->text);
        self::assertSame(json_encode(json_decode($baseline->content[0]->text, false, 512, JSON_THROW_ON_ERROR)),
            json_encode(json_decode($candidate->content[0]->text, false, 512, JSON_THROW_ON_ERROR)));
        self::assertSame($providerText, json_decode($candidate->content[0]->text)->result->content[0]->text);
        self::assertLessThan(strlen(json_encode($baseline)), strlen(json_encode($candidate)));
    }

    #[DataProvider('protocols')]
    public function test_openapi_descriptive_values_survive_actual_sdk_structured_and_text_mirrors(string $protocol): void
    {
        $source = '{"openapi":"3.1.0","paths":{"/fixture":{"get":{"parameters":[{"name":"value","in":"query","schema":{"default":18446744073709551615,"examples":[{},[],{"0":"zero"}]}}]}}}}';
        $reader = new OpenApiOperationCatalog;
        $representation = $reader->describe($source, $reader->parse($source));
        $envelope = ['ok' => true, ...$reader->page($representation->value, withProjection: true)];
        [, $result] = $this->compare(static fn () => $envelope, $protocol);
        $wire = json_decode(json_encode($result, JSON_THROW_ON_ERROR), false, 512, JSON_THROW_ON_ERROR);
        $text = json_decode($result->content[0]->text, false, 512, JSON_THROW_ON_ERROR);
        self::assertSame(json_encode($text), json_encode($wire->structuredContent));
        $schema = $text->operations[0]->parameters[0]->schema;
        self::assertSame('18446744073709551615', $schema->default);
        self::assertInstanceOf(\stdClass::class, $schema->examples[0]);
        self::assertSame([], $schema->examples[1]);
        self::assertSame('zero', $schema->examples[2]->{'0'});
        self::assertSame([['parameters', 0, 'schema', 'default']], $envelope['definition_projections'][0]['representation']['numeric_paths']);
    }

    #[DataProvider('protocols')]
    public function test_native_content_explicit_results_and_non_envelope_shapes_keep_sdk_behavior(string $protocol): void
    {
        $text = new TextContent("raw\n text");
        $image = new ImageContent('AAECAw==', 'image/png');
        $explicit = new CallToolResult([$text], isError: true, structuredContent: ['detail' => 'exact'], meta: ['fixture' => true]);
        foreach ([$text, [$text, $image], ['item' => $image, 'raw' => ['x' => 1]], $explicit,
            [], [1, 2, 3], (object) ['nested' => (object) []], true, false, 7, null, " raw\n text "] as $value) {
            [$baseline, $candidate] = $this->compare(static fn () => $value, $protocol);
            self::assertSame(json_encode($baseline, JSON_THROW_ON_ERROR), json_encode($candidate, JSON_THROW_ON_ERROR));
        }
    }

    #[DataProvider('protocols')]
    public function test_sdk_still_validates_output_schema_and_handles_failures(string $protocol): void
    {
        $schema = ['type' => 'object', 'properties' => ['count' => ['type' => 'integer']], 'required' => ['count']];
        [$baseline, $candidate] = $this->compare(static fn () => ['count' => 3], $protocol, $schema);
        self::assertSame($baseline->structuredContent, $candidate->structuredContent);
        self::assertSame('{"count":3}', $candidate->content[0]->text);
        foreach ([static fn () => ['count' => 'invalid'], static fn () => throw new ToolCallException('fixture tool failure')] as $handler) {
            [$baseline, $candidate] = $this->compare($handler, $protocol, $schema);
            self::assertTrue($candidate->isError);
            self::assertSame(json_encode($baseline), json_encode($candidate));
        }
    }

    /** @return array{CallToolResult,CallToolResult} */
    private function compare(callable $handler, string $protocol, ?array $schema = null): array
    {
        $registry = new Registry;
        $registry->registerTool(new Tool('fixture', null, ['type' => 'object'], null, null, outputSchema: $schema), $handler);
        $delegate = new ReferenceHandler;
        $request = (new CallToolRequest('fixture', []))->withId(1);
        $session = new Session(new InMemorySessionStore);
        $session->set('protocol_version', $protocol);
        $baseline = (new CallToolHandler($registry, $delegate))->handle($request, $session);
        $candidate = (new CallToolHandler($registry, new GatewayToolResultHandler($delegate)))->handle($request, $session);
        self::assertInstanceOf(Response::class, $baseline);
        self::assertInstanceOf(Response::class, $candidate);
        self::assertInstanceOf(CallToolResult::class, $baseline->result);
        self::assertInstanceOf(CallToolResult::class, $candidate->result);

        return [$baseline->result, $candidate->result];
    }
}
