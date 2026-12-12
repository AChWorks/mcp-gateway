<?php

namespace App\Infrastructure\Http\Api;

use App\Infrastructure\Http\OutboundRequestException;

/**
 * Ordered, separately encoded name/value pairs. Unlike PHP's nested query
 * maps, this preserves duplicate names, literal delimiters and boolean text.
 * It can never select a destination or append a fragment.
 */
final readonly class ApiWireParameters
{
    /** @param list<array{name:string,encoded_value:string}> $pairs */
    private function __construct(private array $pairs) {}

    /**
     * @param  array<array-key,mixed>  $pairs
     */
    public static function fromPairs(array $pairs): self
    {
        $encoded = [];
        foreach ($pairs as $pair) {
            if (! is_array($pair) || ! is_string($pair['name'] ?? null) || ! array_key_exists('value', $pair)) {
                self::invalid();
            }
            $encoded[] = [
                'name' => $pair['name'],
                'encoded_value' => rawurlencode(self::scalar($pair['value'])),
            ];
        }

        return self::fromEncodedPairs($encoded);
    }

    /**
     * Internal serializer entry: separators produced by a parameter style
     * may be literal, while delimiters inside actual values stay encoded.
     * Never accepts a raw URI/query string from a caller.
     *
     * @param  array<array-key,mixed>  $pairs
     */
    public static function fromEncodedPairs(array $pairs): self
    {
        $validated = [];
        foreach ($pairs as $pair) {
            if (! is_array($pair)
                || ! is_string($pair['name'] ?? null)
                || $pair['name'] === ''
                || preg_match('/[\x00-\x1f\x7f]/', $pair['name']) === 1
                || ! is_string($pair['encoded_value'] ?? null)
                // Search for invalid bytes/escapes rather than recursively matching
                // each valid byte: the latter exhausts PCRE JIT stack on long values.
                || preg_match("~[^a-zA-Z0-9._\~!\$'()*+,;=:@/?%-]|%(?![0-9a-fA-F]{2})~", $pair['encoded_value']) !== 0) {
                self::invalid();
            }
            $validated[] = ['name' => $pair['name'], 'encoded_value' => $pair['encoded_value']];
        }

        return new self($validated);
    }

    public static function scalar(mixed $value): string
    {
        if ($value === null) {
            return '';
        }
        if (is_bool($value)) {
            return $value ? 'true' : 'false';
        }
        if (! is_scalar($value) || (is_float($value) && ! is_finite($value))) {
            self::invalid();
        }

        return (string) $value;
    }

    public function append(self $other): self
    {
        return new self([...$this->pairs, ...$other->pairs]);
    }

    /** Exact decoded field names, for connector-owned credential slot checks. */
    public function hasName(string $name): bool
    {
        foreach ($this->pairs as $pair) {
            if ($pair['name'] === $name) {
                return true;
            }
        }

        return false;
    }

    /** Preserve a registered document or probe query, without shadowing authentication slots. */
    public function appendToRegisteredQuery(string $fixed, bool $probe = false): string
    {
        foreach (preg_split('/[&;]/', $fixed) ?: [] as $field) {
            $name = urldecode(explode('=', $field, 2)[0]);
            if ($this->hasName($name) || $this->hasName(explode('[', $name, 2)[0])) {
                $subject = $probe ? 'Verification URI' : 'Description URL';
                throw new OutboundRequestException($probe ? 'probe_auth_query_conflict' : 'document_auth_query_conflict', $subject.' query conflicts with the configured authentication slot.', [
                    'source_error_message' => $subject.' query conflicts with the configured authentication slot.',
                    'failure_origin' => 'gateway_admission',
                    'failure_stage' => 'admission',
                ], true);
            }
        }
        $additional = $this->wire();

        return $fixed === '' || $additional === '' ? $fixed.$additional : $fixed.'&'.$additional;
    }

    public function wire(): string
    {
        return implode('&', array_map(
            static fn (array $pair): string => rawurlencode($pair['name']).'='.$pair['encoded_value'],
            $this->pairs,
        ));
    }

    private static function invalid(): never
    {
        throw new OutboundRequestException('invalid_input', 'API parameter representation is invalid.', [], true);
    }
}
