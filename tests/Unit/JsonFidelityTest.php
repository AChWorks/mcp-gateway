<?php

namespace Tests\Unit;

use App\Support\JsonFidelity;
use PHPUnit\Framework\TestCase;

final class JsonFidelityTest extends TestCase
{
    public function test_projection_and_metadata_only_inspection_agree_without_changing_native_control_value(): void
    {
        $json = '{"ordinary":42,"data":{"large":9223372036854775809,"fraction":0.123456789012345678901,"label":"first","label":"second","empty":{},"list":[]}}';
        $native = json_decode($json);
        $observed = JsonFidelity::inspect($json, $native, normalize: false);
        $projected = JsonFidelity::inspect($json, $native);
        self::assertSame($native, $observed['value']);
        self::assertIsFloat($native->data->large);
        self::assertTrue($projected['inspection_complete']);
        self::assertTrue($projected['numeric_values_as_strings']);
        self::assertTrue($projected['duplicate_members_omitted']);
        self::assertSame(array_diff_key($observed, ['value' => true]), array_diff_key($projected, ['value' => true]));
        self::assertSame('{"ordinary":42,"data":{"large":"9223372036854775809","fraction":"0.123456789012345678901","label":"second","empty":{},"list":[]}}',
            json_encode($projected['value'], JSON_THROW_ON_ERROR));
    }

    public function test_exact_member_recovery_does_not_include_nested_names_or_other_root_members(): void
    {
        $result = '{"nested":{"result":{"x":"a } ] { b"}},"list":[{"value":1},{}],"escaped":"\\u003a","number":1.00}';
        $message = ' { "before": {"result":{}}, "\\u0072esult" : '.$result.', "after":{"result":{"more":2}} } ';
        self::assertSame($result, JsonFidelity::objectMemberJson($message, 'result'));
        self::assertNull(JsonFidelity::objectMemberJson('{"result":{},"result":{"x":2}}', 'result'));
        self::assertNull(JsonFidelity::objectMemberJson('{"result":[{"x":2}]}', 'result'));
        self::assertNull(JsonFidelity::objectMemberJson('{"other":{"result":{}}}', 'result'));
    }
}
