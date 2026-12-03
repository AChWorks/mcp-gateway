<?php

namespace Tests\Unit;

use App\Infrastructure\Http\Api\ApiResponseProjection;
use App\Infrastructure\Http\SafeHttpResponse;
use Tests\TestCase;

final class ApiResponseProjectionTest extends TestCase
{
    public function test_json_projection_retains_unaffected_fields_and_reports_loss(): void
    {
        $response = new SafeHttpResponse(200, ['Content-Type' => ['application/json'], 'X-Request-ID' => ['fixture-request']],
            '{"items":[{"name":"alpha","echo":"fixture-value"},{"name":"beta","nested":{"fixture-value":"discard","safe":42}}],"empty":{},"count":2}');
        $result = (new ApiResponseProjection)->project($response, ['fixture-value']);
        self::assertSame('json', $result['data_format']);
        self::assertSame('alpha', $result['data']->items[0]->name);
        self::assertNull($result['data']->items[0]->echo);
        self::assertSame('beta', $result['data']->items[1]->name);
        self::assertSame(42, $result['data']->items[1]->nested->safe);
        self::assertFalse(property_exists($result['data']->items[1]->nested, 'fixture-value'));
        self::assertSame('{}', json_encode($result['data']->empty));
        self::assertSame(2, $result['data']->count);
        self::assertFalse($result['projection']['complete']);
        self::assertTrue($result['projection']['body_redacted']);
        self::assertStringNotContainsString('fixture-value', json_encode($result));
        self::assertSame(['fixture-request'], $result['headers']['X-Request-ID']);
    }

    public function test_unlocalizable_echo_across_json_boundaries_is_withheld(): void
    {
        $result = (new ApiResponseProjection)->project(
            new SafeHttpResponse(200, ['Content-Type' => ['application/json']], '{"safe":true}'),
            ['safe":true']
        );
        self::assertSame('redacted', $result['data_format']);
        self::assertNull($result['data']);
        self::assertFalse($result['projection']['complete']);
    }

    public function test_encoded_scalar_echo_and_opaque_response_are_not_disclosed(): void
    {
        $projector = new ApiResponseProjection;
        $response = new SafeHttpResponse(200, ['Content-Type' => ['application/json']],
            '{"safe":true,"encoded":"fixture%2Dvalue","number":723198}');
        $result = $projector->project($response, ['fixture-value', '723198']);
        self::assertTrue($result['data']->safe);
        self::assertNull($result['data']->encoded);
        self::assertNull($result['data']->number);
        self::assertFalse($result['projection']['complete']);
        $opaque = $projector->project(new SafeHttpResponse(200, ['Content-Type' => ['application/octet-stream']], 'fixture-value'), ['fixture-value']);
        self::assertSame('redacted', $opaque['data_format']);
        self::assertNull($opaque['data']);
    }
}
