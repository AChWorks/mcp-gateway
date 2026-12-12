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

    public function test_associative_projection_reuses_native_round_trip_and_restores_typed_loss(): void
    {
        $exact = '{"ordinary":[1,2],"label":"sample"}';
        $native = json_decode($exact, true, 64, JSON_THROW_ON_ERROR);
        $result = JsonFidelity::inspectAssociative($exact, $native, 64);
        self::assertSame($native, $result['value']);
        self::assertTrue($result['round_trips']);
        self::assertTrue($result['inspection_complete']);

        $source = '{"map":{},"list":[],"numericKeys":{"0":"zero"},"big":9223372036854775809,"fraction":0.123456789012345678901,"label":"first","label":"last","escaped":"\u003a"}';
        $native = json_decode($source, true, 64, JSON_THROW_ON_ERROR);
        $result = JsonFidelity::inspectAssociative($source, $native, 64);
        $reference = JsonFidelity::inspect($source, json_decode($source, false, 64, JSON_THROW_ON_ERROR));
        self::assertSame(array_diff_key($reference, ['value' => true]), array_diff_key($result, ['value' => true]));
        self::assertSame(json_encode($reference['value'], JSON_THROW_ON_ERROR), json_encode($result['value'], JSON_THROW_ON_ERROR));
        self::assertSame('9223372036854775809', $result['value']->big);
        self::assertSame('0.123456789012345678901', $result['value']->fraction);
        self::assertSame('{"0":"zero"}', json_encode($result['value']->numericKeys, JSON_THROW_ON_ERROR));
        self::assertTrue($result['duplicate_members_omitted']);
    }

    public function test_large_valid_multiline_json_retains_tokens_and_exact_result(): void
    {
        $text = str_repeat("line\n", 1_000_000).'\\"quote: 12345678901234567890';
        $result = '{"text":'.json_encode($text, JSON_THROW_ON_ERROR).',"number":1e400,"normal":42}';
        $json = '{"result":'.$result.'}';
        $native = json_decode($json, false, 64, JSON_THROW_ON_ERROR);
        self::assertLessThan(8 * 1024 * 1024, strlen($json));
        self::assertFalse(json_encode($native));
        $observed = JsonFidelity::inspect($json, $native, normalize: false);
        self::assertTrue($observed['inspection_complete']);
        self::assertTrue($observed['numeric_values_as_strings']);
        $original = JsonFidelity::objectMemberJson($json, 'result');
        self::assertNotNull($original);
        self::assertSame(hash('sha256', $result), hash('sha256', $original));
        $projected = JsonFidelity::inspect($original, $native->result);
        self::assertTrue($projected['inspection_complete']);
        self::assertSame('1e400', $projected['value']->number);
        self::assertSame(42, $projected['value']->normal);
        self::assertSame(hash('sha256', $text), hash('sha256', $projected['value']->text));
    }

    public function test_native_valid_string_escapes_do_not_change_token_boundaries(): void
    {
        foreach (range(0, 9) as $slashes) {
            $text = str_repeat('\\', $slashes).'" } ] : 1e400 "'.str_repeat('\\', $slashes);
            $result = '{"text":'.json_encode($text, JSON_THROW_ON_ERROR).',"number":1e400,"escaped":"\u003a"}';
            $json = '{"before":'.json_encode($text, JSON_THROW_ON_ERROR).',"result":'.$result.',"after":true}';
            $native = json_decode($json, false, 64, JSON_THROW_ON_ERROR);
            self::assertSame($result, JsonFidelity::objectMemberJson($json, 'result'));
            $projected = JsonFidelity::inspect($json, $native);
            self::assertTrue($projected['inspection_complete']);
            self::assertTrue($projected['numeric_values_as_strings']);
            self::assertFalse($projected['duplicate_members_omitted']);
            self::assertSame($text, $projected['value']->result->text);
            self::assertSame('1e400', $projected['value']->result->number);
            self::assertSame(':', $projected['value']->result->escaped);
        }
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
        self::assertNull(JsonFidelity::arrayElementsJson('{"items":[]}'));
        self::assertNull(JsonFidelity::arrayElementsJson('"ordinary"'));
        self::assertNull(JsonFidelity::arrayElementsJson('null'));
        self::assertNull(JsonFidelity::objectMemberJson('[{"result":{}}]', 'result'));
    }

    public function test_selected_list_entries_keep_original_indices_and_validate_complete_page_alignment(): void
    {
        $elements = ['{"name":"first","nested":[{},[]]}', 'null', '"quoted , ]"', '{"name":"last","number":0.123456789012345678901}'];
        $list = '[ '.implode(", \n ", $elements).' ]';
        self::assertSame([0 => $elements[0], 3 => $elements[3]], JsonFidelity::arrayElementsJson($list, [3, 0], 4));
        self::assertSame([1 => $elements[1], 2 => $elements[2]], JsonFidelity::arrayElementsJson($list, [1, 2], 4));
        self::assertSame([], JsonFidelity::arrayElementsJson($list, [], 4));
        self::assertSame($elements, JsonFidelity::arrayElementsJson($list, expectedCount: 4));
        self::assertNull(JsonFidelity::arrayElementsJson($list, [0], 3));
        self::assertNull(JsonFidelity::arrayElementsJson($list, [0], 5));
        self::assertNull(JsonFidelity::arrayElementsJson($list, [4], 4));
        self::assertNull(JsonFidelity::arrayElementsJson($list, [], 3));
        self::assertSame([], JsonFidelity::arrayElementsJson("[ \n ]", [], 0));
        self::assertNull(JsonFidelity::arrayElementsJson('[]', [0], 0));
        self::assertSame([0 => '{}'], JsonFidelity::arrayElementsJson('[ {} ]', [0], 1));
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
