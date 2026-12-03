<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OutboundRequestException;

/** RFC 6749 scope syntax, without guessing provider-specific privileges. */
final class OAuthScopeSet
{
    /** @return list<string> */
    public static function fromString(string $scope): array
    {
        return $scope === '' ? [] : self::fromList(explode(' ', $scope));
    }

    /** @return list<string> */
    public static function fromList(mixed $scopes): array
    {
        if (! is_array($scopes) || ! array_is_list($scopes)) {
            throw new OutboundRequestException('invalid_oauth_scope', 'OAuth scope metadata is invalid.', [], true);
        }
        $result = [];
        $seen = [];
        foreach ($scopes as $scope) {
            if (! is_string($scope) || preg_match('/^[\x21\x23-\x5B\x5D-\x7E]+$/D', $scope) !== 1) {
                throw new OutboundRequestException('invalid_oauth_scope', 'OAuth scope metadata is invalid.', [], true);
            }
            if (! isset($seen[$scope])) {
                $seen[$scope] = true;
                $result[] = $scope;
            }
        }

        return $result;
    }

    /** @param list<string> ...$sets
     * @return list<string>
     */
    public static function union(array ...$sets): array
    {
        return self::fromList(array_merge(...$sets));
    }
}
