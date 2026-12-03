<?php

namespace Tests\Unit;

use App\Infrastructure\Http\Api\ApiParameterSerializer;
use App\Infrastructure\Http\Api\ApiWireParameters;
use App\Infrastructure\Http\OutboundRequestException;
use PHPUnit\Framework\TestCase;

final class ApiParameterSerializerTest extends TestCase
{
    public function test_wire_values_preserve_order_duplicates_types_and_delimiters(): void
    {
        $encoder = new ApiParameterSerializer;
        $query = $encoder->query(['name' => 'tag', 'in' => 'query'], ['a,b', 'x&y'])
            ->append($encoder->query(['name' => 'filter', 'style' => 'deepObject'], ['active' => true]))
            ->append(ApiWireParameters::fromPairs([['name' => 'empty', 'value' => '']]));
        self::assertSame('tag=a%2Cb&tag=x%26y&filter%5Bactive%5D=true&empty=', $query->wire());
        self::assertTrue($query->hasName('tag'));
        self::assertFalse($query->hasName('Tag'));
        self::assertSame('tag=a%2Cb,c', $encoder->query(['name' => 'tag', 'explode' => false], ['a,b', 'c'])->wire());
        self::assertSame('tag=a%20b', $encoder->query(['name' => 'tag', 'style' => 'spaceDelimited'], ['a', 'b'])->wire());
        self::assertSame('tag=a%7Cb', $encoder->query(['name' => 'tag', 'collectionFormat' => 'pipes'], ['a', 'b'])->wire());
        self::assertSame('tag=a&tag=b', $encoder->query(['name' => 'tag', 'collectionFormat' => 'multi'], ['a', 'b'])->wire());
        self::assertSame('x=a/b%26c%23d%2Be', $encoder->query(['name' => 'x', 'allowReserved' => true], 'a/b&c#d+e')->wire());
    }

    public function test_path_header_and_cookie_styles_preserve_wire_delimiters(): void
    {
        $encoder = new ApiParameterSerializer;
        self::assertSame('a%2Cb,c', $encoder->path(['name' => 'id'], ['a,b', 'c']));
        self::assertSame('.a.b', $encoder->path(['name' => 'id', 'style' => 'label', 'explode' => true], ['a', 'b']));
        self::assertSame(';id=a;id=b', $encoder->path(['name' => 'id', 'style' => 'matrix', 'explode' => true], ['a', 'b']));
        self::assertSame(';R=100;G=200', $encoder->path(['name' => 'color', 'style' => 'matrix', 'explode' => true], ['R' => 100, 'G' => 200]));
        self::assertSame('R=100,G=200', $encoder->header(['name' => 'X-Filter', 'explode' => true], ['R' => 100, 'G' => 200]));
        self::assertSame([['name' => 'sid', 'value' => 'a%20b']], $encoder->cookie(['name' => 'sid'], 'a b'));
        self::assertSame('value=%7B%22active%22%3Atrue%7D', $encoder->query(['name' => 'value', 'content' => ['application/json' => []]], ['active' => true])->wire());
    }

    public function test_direct_query_accepts_repeated_names_without_php_bracket_coercion(): void
    {
        self::assertSame('tag=a&tag=b&flag=false', (new ApiParameterSerializer)->directQuery(['tag' => ['a', 'b'], 'flag' => false])->wire());
    }

    public function test_encoded_pairs_cannot_inject_a_second_field_or_fragment(): void
    {
        $this->expectException(OutboundRequestException::class);
        ApiWireParameters::fromEncodedPairs([['name' => 'tag', 'encoded_value' => 'a&other=bad']]);
    }
}
