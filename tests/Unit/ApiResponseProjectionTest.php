<?php

namespace Tests\Unit;

use App\Infrastructure\Http\Api\ApiCredentialEcho;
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

    public function test_credential_echo_preserves_raw_and_form_decoding_paths(): void
    {
        // A plus can exist initially or emerge several percent-decoding
        // passes later. Neither decoding interpretation may be discarded.
        $cases = [
            ['safe+value', 'safe value'],
            ['safe%2Bvalue', 'safe value'],
            ['safe%252Bvalue', 'safe value'],
            ['safe%252Bvalue', 'safe+value'],
            ['safe%20value', 'safe value'],
            ['{"safe":"safe%252Bvalue"}', 'safe value'],
            ['{"duplicate":"\\u0073afe%2Bvalue","duplicate":"ordinary"}', 'safe value'],
            ['{"safe":"ordinary","safe%252Bvalue":true}', 'safe value'],
            ['safe%2525252525252525252Bvalue', 'unrelated-key'],
        ];
        foreach ($cases as [$text, $key]) {
            self::assertSame(['value' => '[REDACTED]', 'complete' => false], ApiCredentialEcho::project($text, [$key]));
            self::assertSame('[REDACTED]', ApiCredentialEcho::redactCredentialEcho($text, $key));
        }

        foreach (['ordinary', 'safe%252Bvalue', '{"field":"safe%252Bvalue"}', '{"empty":{},"items":[]}'] as $text) {
            self::assertSame(['value' => $text, 'complete' => true], ApiCredentialEcho::project($text, ['unrelated-key']));
        }

        $path = '/keep/safe%252Bvalue/after';
        self::assertSame([
            'method' => 'GET',
            'relative_path' => '/keep/[REDACTED]/after',
            'path_sha256' => hash('sha256', $path),
        ], ApiCredentialEcho::apiIdentity('GET', $path, 'safe value'));
    }

    public function test_existence_only_echo_matching_removes_covered_keys_without_changing_detection(): void
    {
        $keys = ['Bearer fixture-token', 'fixture-token', '', 'Basic Zml4dHVyZQ==',
            'Zml4dHVyZQ==', 'fixture-token', 'unrelated', 'other-fixture-token'];
        $minimal = ApiCredentialEcho::matchKeys($keys);
        self::assertSame(['fixture-token', 'Zml4dHVyZQ==', 'unrelated'], $minimal);
        self::assertSame([], ApiCredentialEcho::matchKeys(['', '']));
        self::assertSame(['a', 'b'], ApiCredentialEcho::matchKeys(['cab', 'a', 'b']));
        foreach ([
            'ordinary', 'Bearer fixture-token', 'fixture-token', 'Basic Zml4dHVyZQ==',
            'Bearer%20fixture%2Dtoken', 'Bearer%2520fixture%252Dtoken',
            '{"duplicate":"Bearer \u0066ixture-token","duplicate":"ordinary"}',
            'unrelated', '%2525252525252525252B', str_repeat('[', 64).'null'.str_repeat(']', 64),
        ] as $text) {
            self::assertSame(ApiCredentialEcho::project($text, $keys), ApiCredentialEcho::project($text, $minimal));
        }

        $response = new SafeHttpResponse(200, ['Content-Type' => ['application/json']], '{"literal":"Bearer fixture-token","safe":1,"encoded":"fixture%2Dtoken"}');
        self::assertSame(
            json_encode((new ApiResponseProjection)->project($response, $minimal), JSON_THROW_ON_ERROR),
            json_encode((new ApiResponseProjection)->project($response, $keys), JSON_THROW_ON_ERROR),
        );
    }

    public function test_plain_and_scalar_credential_checks_preserve_encoded_and_depth_boundaries(): void
    {
        $absent = 'fixture-absent';
        foreach (['', 'ordinary', " \t\r\nnull", 'false', '1e400', '-0.125', 'not-json',
            "\x00\xff", " \n{\"value\":42}", '[[true,false],null]', '"ordinary"'] as $plain) {
            self::assertSame(['value' => $plain, 'complete' => true], ApiCredentialEcho::project($plain, [$absent]));
            self::assertSame($plain, ApiCredentialEcho::redactCredentialEcho($plain, $absent));
        }
        foreach ([
            ['ordinary literal', 'literal'],
            ['value%2Bname', 'value name'],
            ['value%252Bname', 'value+name'],
            ['{"duplicate":"\u0061lpha","duplicate":"safe"}', 'alpha'],
            ['{"\u0031":"ordinary"}', '1'],
            ['{"nested":"[\"a%2Bb\"]"}', 'a b'],
            ['"\u0061"', 'a'],
            ['42', '42'],
        ] as [$text, $key]) {
            self::assertSame(['value' => '[REDACTED]', 'complete' => false], ApiCredentialEcho::project($text, [$key]));
            self::assertSame('[REDACTED]', ApiCredentialEcho::redactCredentialEcho($text, $key));
        }

        // Preserve the existing fail-closed boundary even for valid JSON
        // scalars with no escapes and nested strings containing scalar JSON.
        foreach ([
            [61, '" 42 "', false], [61, '"ordinary"', true],
            [62, 'null', true], [62, '0', true], [62, 'true', true],
            [62, '"ordinary"', false], [63, 'null', false],
            [63, '0', false], [63, 'true', false], [64, 'false', false],
        ] as [$depth, $value, $complete]) {
            $text = str_repeat('[', $depth).$value.str_repeat(']', $depth);
            self::assertSame(['value' => $complete ? $text : '[REDACTED]', 'complete' => $complete],
                ApiCredentialEcho::project($text, [$absent]));
        }
    }

    public function test_no_secret_projection_preserves_nested_json_types_and_completeness(): void
    {
        $wire = '{"object":{},"list":[],"nested":[{"number":7,"value":null,"flag":false,"zero":0,"empty":""}],"0":"numeric key"}';
        $result = (new ApiResponseProjection)->project(
            new SafeHttpResponse(200, ['Content-Type' => ['application/json']], $wire), []
        );

        self::assertSame('json', $result['data_format']);
        self::assertSame($wire, json_encode($result['data'], JSON_THROW_ON_ERROR));
        self::assertSame(['complete' => true, 'body_redacted' => false, 'omitted_header_values' => 0], $result['projection']);
    }

    public function test_body_only_projection_reuses_lossless_output_without_disclosing_response_headers(): void
    {
        $projector = new ApiResponseProjection;
        $wire = '{"object":{},"list":[],"data":[{"id":17,"flag":false}]}';
        $response = new SafeHttpResponse(200, ['Content-Type' => ['application/json'], 'X-Private' => ['fixture-key']], $wire);
        $full = $projector->project($response, ['fixture-key']);
        $body = $projector->projectBody($response, ['fixture-key'], retainPartialBody: false);
        self::assertSame('json', $body['data_format']);
        self::assertSame($wire, json_encode($body['data'], JSON_THROW_ON_ERROR));
        self::assertSame(json_encode($full['data'], JSON_THROW_ON_ERROR), json_encode($body['data'], JSON_THROW_ON_ERROR));
        self::assertFalse($full['projection']['complete']);
        self::assertTrue($body['projection']['complete']);
        self::assertArrayNotHasKey('headers', $body);

        $opaque = $projector->projectBody(new SafeHttpResponse(200, [], '{"echo":"fixture-key"}'),
            ['fixture-key'], retainPartialBody: false);
        self::assertSame('redacted', $opaque['data_format']);
        self::assertSame('[REDACTED]', $opaque['data']);
        self::assertFalse($opaque['projection']['complete']);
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

    public function test_representable_numbers_remain_structured_and_lossy_numbers_preserve_original_json(): void
    {
        $projector = new ApiResponseProjection;
        $headers = ['Content-Type' => ['application/json']];
        $ordinary = '{"integer":42,"decimal":0.125,"ordinary":0.1,"exponent":1.0e-25,"string":"9223372036854775808","zero":0}';
        $result = $projector->project(new SafeHttpResponse(200, $headers, $ordinary), []);
        self::assertSame('json', $result['data_format']);
        self::assertSame(42, $result['data']->integer);
        self::assertSame(0.125, $result['data']->decimal);
        self::assertSame(0.1, $result['data']->ordinary);
        self::assertSame(1.0e-25, $result['data']->exponent);
        self::assertSame('9223372036854775808', $result['data']->string);
        self::assertTrue($result['projection']['complete']);

        // Equivalent decimal notation and numeric-looking string tokens
        // must not force a text fallback merely because formatting differs.
        $ordinary = '{"decimal":0.1000,"exponent":0.0000000000000000000000001,"signed":-1.2500e+02,"literal":"escaped \\" 12345678901234567890","key12345678901234567890":true}';
        $result = $projector->project(new SafeHttpResponse(200, $headers, $ordinary), []);
        self::assertSame('json', $result['data_format']);
        self::assertSame(0.1, $result['data']->decimal);
        self::assertSame(1.0e-25, $result['data']->exponent);
        self::assertSame(-125.0, $result['data']->signed);
        self::assertSame('escaped " 12345678901234567890', $result['data']->literal);
        self::assertTrue($result['data']->key12345678901234567890);
        self::assertTrue($result['projection']['complete']);

        foreach (['9223372036854775808', '-9223372036854775809', '9007199254740993.0',
            '1.0000000000000001', '1e-400', '1e400', '1e-9999999999999999999999999', '1e9999999999999999999999999', '-0'] as $number) {
            $wire = '{"nested":[{"number":'.$number.'}],"safe":true,"literal":"escaped \\" 12345678901234567890"}';
            $result = $projector->project(new SafeHttpResponse(200, $headers, $wire), []);
            self::assertSame('text', $result['data_format'], $number);
            self::assertSame($wire, $result['data']);
            self::assertTrue($result['projection']['complete']);
            self::assertFalse($result['projection']['body_redacted']);
        }
    }

    public function test_large_safe_json_uses_exact_evidence_without_erasing_partial_data(): void
    {
        $projector = new ApiResponseProjection;
        $headers = ['Content-Type' => ['application/json']];
        $text = str_repeat("line\n", 1_000_000);
        $body = '{"text":'.json_encode($text, JSON_THROW_ON_ERROR).',"number":1e400,"ordinary":42';
        $wire = $body.'}';
        $response = new SafeHttpResponse(200, $headers, $wire);
        foreach ([$projector->project($response, ['unrelated-fixture-key']),
            $projector->projectBody($response, ['unrelated-fixture-key'], retainPartialBody: false)] as $result) {
            self::assertSame('text', $result['data_format']);
            self::assertTrue($result['projection']['complete']);
            self::assertSame(hash('sha256', $wire), hash('sha256', $result['data']));
        }
        // The credential exists only in a discarded duplicate member of the
        // original text. An ordinary native decode cannot establish disclosure.
        $response = new SafeHttpResponse(200, $headers,
            $body.',"label":"fixture-\u006bey","label":"ordinary"}');
        $partial = $projector->project($response, ['fixture-key']);
        self::assertSame('json', $partial['data_format']);
        self::assertFalse($partial['projection']['complete']);
        self::assertTrue($partial['projection']['duplicate_members_omitted']);
        self::assertTrue($partial['projection']['numeric_values_as_strings']);
        self::assertSame('1e400', $partial['data']->number);
        self::assertSame(42, $partial['data']->ordinary);
        self::assertSame(hash('sha256', $text), hash('sha256', $partial['data']->text));
        self::assertSame('ordinary', $partial['data']->label);
        $whole = $projector->projectBody($response, ['fixture-key'], retainPartialBody: false);
        self::assertSame('redacted', $whole['data_format']);
        self::assertSame('[REDACTED]', $whole['data']);
    }

    public function test_duplicate_object_members_retain_exact_safe_wire_without_collapsing_values(): void
    {
        $projector = new ApiResponseProjection;
        $headers = ['Content-Type' => ['application/json']];
        foreach ([
            '{"value":1,"value":2}',
            '{"outer":{"nested":{},"nested":{"a":3}},"items":[]}',
            '{"name":1,"\u006eame":2}',
            '{"items":[{"0":1,"0":2}]}',
            '{"same":1,"same":1}',
            '{"x":1,"x":2,"escaped":"\u003a"}',
            '{"x":1,"x":2,"escaped":"\u003A"}',
            '{"x":1,"\u0078":2,"escaped":"\u003a"}',
            '{"x":1,"x":2,"quoted":"\\"value\\""}',
        ] as $wire) {
            $response = new SafeHttpResponse(200, $headers, $wire);
            foreach ([$projector->project($response, []),
                $projector->projectBody($response, [], retainPartialBody: false)] as $result) {
                self::assertSame('text', $result['data_format'], $wire);
                self::assertSame($wire, $result['data']);
                self::assertTrue($result['projection']['complete']);
            }
        }

        foreach ([
            '{"outer":{"value":1},"other":{"value":2}}',
            '{"x":1,"escaped":"\u003a","other":2}',
            '{"x":1,"escaped":"\u003A","other":2}',
            ' { "key" : "colon: inside string", "list" : [ { "key" : 2 }, {} ] } ',
            '{"\u0061":1,"b":2,"nested":{"a":3},"escaped":"\\"quoted: text\\""}',
        ] as $wire) {
            $result = $projector->project(new SafeHttpResponse(200, $headers, $wire), []);
            self::assertSame('json', $result['data_format'], $wire);
            self::assertSame(json_encode(json_decode($wire), JSON_THROW_ON_ERROR), json_encode($result['data'], JSON_THROW_ON_ERROR));
            self::assertTrue($result['projection']['complete']);
        }
    }

    public function test_duplicate_members_disclose_incomplete_selective_projection_without_revealing_credentials(): void
    {
        $projector = new ApiResponseProjection;
        $wire = '{"value":1,"value":2,"echo":"fixture-token","other":true}';
        $response = new SafeHttpResponse(200, ['Content-Type' => ['application/json']], $wire);
        $partial = $projector->project($response, ['fixture-token']);
        self::assertSame('json', $partial['data_format']);
        self::assertSame(2, $partial['data']->value);
        self::assertTrue($partial['data']->other);
        self::assertNull($partial['data']->echo);
        self::assertTrue($partial['projection']['duplicate_members_omitted']);
        self::assertFalse($partial['projection']['complete']);
        self::assertStringNotContainsString('fixture-token', json_encode($partial, JSON_THROW_ON_ERROR));

        $whole = $projector->projectBody($response, ['fixture-token'], retainPartialBody: false);
        self::assertSame('redacted', $whole['data_format']);
        self::assertSame('[REDACTED]', $whole['data']);
        self::assertFalse($whole['projection']['complete']);
    }

    public function test_lossy_numbers_and_credential_echo_preserve_safe_fields_without_undisclosed_type_changes(): void
    {
        $wire = '{"id":9223372036854775808,"nested":[9007199254740993.0,3.5,{"safe":true}],"echo":"fixture-token","numeric_echo":123456789012345678901}';
        $result = (new ApiResponseProjection)->project(
            new SafeHttpResponse(201, ['Content-Type' => ['application/vnd.fixture+json']], $wire),
            ['fixture-token', '123456789012345678901']
        );
        self::assertSame(201, $result['http_status']);
        self::assertSame('json', $result['data_format']);
        self::assertSame('9223372036854775808', $result['data']->id);
        self::assertSame('9007199254740993.0', $result['data']->nested[0]);
        self::assertSame(3.5, $result['data']->nested[1]);
        self::assertTrue($result['data']->nested[2]->safe);
        self::assertNull($result['data']->echo);
        self::assertNull($result['data']->numeric_echo);
        self::assertFalse($result['projection']['complete']);
        self::assertTrue($result['projection']['body_redacted']);
        self::assertTrue($result['projection']['numeric_values_as_strings']);
        self::assertStringNotContainsString('fixture-token', json_encode($result));
        self::assertStringNotContainsString('123456789012345678901', json_encode($result));
    }

    public function test_non_json_and_unlocalizable_echo_do_not_gain_numeric_fallback(): void
    {
        $projector = new ApiResponseProjection;
        $binary = "\x00\xff12345678901234567890";
        $result = $projector->project(new SafeHttpResponse(200, ['Content-Type' => ['application/octet-stream']], $binary), []);
        self::assertSame('base64', $result['data_format']);
        self::assertSame($binary, base64_decode($result['data'], true));
        self::assertTrue($result['projection']['complete']);
        $plain = '9007199254740993.0';
        $result = $projector->project(new SafeHttpResponse(200, ['Content-Type' => ['text/plain']], $plain), []);
        self::assertSame('text', $result['data_format']);
        self::assertSame($plain, $result['data']);
        self::assertTrue($result['projection']['complete']);
        $result = $projector->project(new SafeHttpResponse(200, ['Content-Type' => ['application/json']],
            '{"safe":true,"id":9223372036854775808}'), ['safe":true']);
        self::assertSame('redacted', $result['data_format']);
        self::assertNull($result['data']);
        self::assertFalse($result['projection']['complete']);
    }
}
