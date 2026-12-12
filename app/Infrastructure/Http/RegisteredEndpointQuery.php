<?php

namespace App\Infrastructure\Http;

/** Raw routing-query syntax; never establishes destination or credential authority. */
final class RegisteredEndpointQuery
{
    public static function valid(string $query): bool
    {
        return preg_match("~^(?:[a-zA-Z0-9._\\~!\\$&'()*+,;=:@/?-]|%[0-9a-fA-F]{2})*$~D", $query) === 1;
    }
}
