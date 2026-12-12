<?php

namespace App\Support;

use Generator;

/**
 * Selected token spans in JSON already accepted by the native decoder.
 * No second grammar or PCRE resource limit; never use these spans to validate
 * an untrusted wire message or reinterpret native protocol control fields.
 */
final class ValidatedJsonTokens
{
    /**
     * Strings are always skipped as whole tokens, even when not requested.
     * Scan only the punctuation and number tokens needed by the consumer;
     * irrelevant whitespace, literals and separators require no PHP token loop.
     *
     * @return Generator<int,int,mixed,bool> Start => exclusive end; false on an incomplete scan.
     */
    public static function scan(string $json, string $symbols = '', bool $strings = true, bool $numbers = false): Generator
    {
        $length = strlen($json);
        $mask = '"'.$symbols.($numbers ? '-0123456789' : '');
        $offset = 0;
        while ($offset < $length) {
            $start = $offset + strcspn($json, $mask, $offset);
            if ($start === $length) {
                break;
            }
            $first = $json[$start];
            if ($first === '"') {
                // A quote closes a string exactly when its immediately
                // preceding backslash run is even. Native byte searches
                // skip ordinary text and other escapes without PHP loops.
                // Successive searches and backslash runs are disjoint.
                $offset = $start + 1;
                do {
                    $quote = strpos($json, '"', $offset);
                    if ($quote === false) {
                        return false;
                    }
                    $before = $quote;
                    while ($before > $offset && $json[$before - 1] === '\\') {
                        $before--;
                    }
                    $offset = $quote + 1;
                } while (($quote - $before) % 2 !== 0);
                if ($strings) {
                    yield $start => $offset;
                }

                continue;
            }
            $offset = $numbers && str_contains('-0123456789', $first)
                ? $start + strspn($json, '0123456789.eE+-', $start)
                : $start + 1;
            yield $start => $offset;
        }

        return true;
    }
}
