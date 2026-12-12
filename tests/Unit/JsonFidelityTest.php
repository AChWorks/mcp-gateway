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

    public function test_original_list_entries_preserve_indices_nested_values_and_exact_text(): void
    {
        $elements = ['{"nested":[1,{"name":"a ] , } b"}],"quantity":9223372036854775809}', 'null', '42', '"quoted , ]"', '[]', '{}'];
        $list = '['.implode(", \n ", $elements).']';
        $root = '{"other":{"items":[]},"items":'.$list.',"tail":{}}';
        self::assertSame($list, JsonFidelity::arrayMemberJson($root, 'items'));
        self::assertSame($elements, JsonFidelity::arrayElementsJson($list));
        self::assertSame([], JsonFidelity::arrayElementsJson('[ ]'));
        self::assertNull(JsonFidelity::arrayMemberJson('{"items":[],"items":[1]}', 'items'));
        self::assertNull(JsonFidelity::arrayMemberJson('{"items":{}}', 'items'));
    }

    public function test_unavailable_native_numbers_do_not_erase_serializable_siblings(): void
    {
        $native = json_decode('{"valid":42,"nested":{"unavailable":1e400,"kept":"data"},"list":[1,-1e400,2],"empty":{}}');
        $count = 0;
        $safe = JsonFidelity::replaceNonFinite($native, $count);
        self::assertSame(2, $count);
        self::assertSame('{"valid":42,"nested":{"unavailable":null,"kept":"data"},"list":[1,null,2],"empty":{}}',
            json_encode($safe, JSON_THROW_ON_ERROR));
        self::assertTrue(is_infinite($native->nested->unavailable));
    }
}
