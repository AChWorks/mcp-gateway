<?php

namespace App\Infrastructure\Http\Api;

use App\Infrastructure\Http\OutboundRequestException;

/**
 * Maps OpenAPI's parameter styles to wire representations. A catalog
 * describes serialization, not admission or a destination. The caller
 * retains explicit request mode for undocumented or unsupported styles.
 */
final class ApiParameterSerializer
{
    /**
     * @param  array<string,mixed>  $definition
     */
    public function query(array $definition, mixed $value): ApiWireParameters
    {
        $name = $this->name($definition);
        if (($definition['in'] ?? null) === 'querystring') {
            if (array_key_first((array) ($definition['content'] ?? [])) !== 'application/x-www-form-urlencoded'
                || ! is_array($value)) {
                self::unsupported();
            }

            return $this->directQuery($value);
        }
        if (isset($definition['content'])) {
            return ApiWireParameters::fromPairs([['name' => $name, 'value' => $this->content($definition, $value)]]);
        }
        $reserved = ($definition['allowReserved'] ?? false) === true;
        $encode = static fn (mixed $v): string => self::encodeQueryValue(ApiWireParameters::scalar($v), $reserved);
        $style = $definition['style'] ?? 'form';
        $explode = $definition['explode'] ?? ($style === 'form');
        $collection = $definition['collectionFormat'] ?? null;
        if ($collection !== null) {
            $style = match ($collection) {
                'csv', 'multi' => 'form',
                'ssv' => 'spaceDelimited',
                'tsv' => 'tabDelimited',
                'pipes' => 'pipeDelimited',
                default => self::unsupported(),
            };
            $explode = $collection === 'multi';
        }
        if (! is_array($value)) {
            return ApiWireParameters::fromEncodedPairs([['name' => $name, 'encoded_value' => $encode($value)]]);
        }

        $pairs = [];
        $list = array_is_list($value);
        if ($style === 'deepObject') {
            if ($list && $value !== []) {
                self::unsupported();
            }
            foreach ($value as $key => $part) {
                $pairs[] = ['name' => $name.'['.$key.']', 'encoded_value' => $encode($part)];
            }
        } elseif ($style === 'form' && $explode) {
            foreach ($value as $key => $part) {
                $pairs[] = ['name' => $list ? $name : (string) $key, 'encoded_value' => $encode($part)];
            }
        } else {
            $separator = match ($style) {
                'form' => ',',
                'spaceDelimited' => '%20',
                'pipeDelimited' => '%7C',
                'tabDelimited' => '%09',
                default => self::unsupported(),
            };
            if ($style !== 'form' && $explode) {
                self::unsupported();
            }
            $parts = [];
            foreach ($value as $key => $part) {
                if (! $list) {
                    $parts[] = $encode((string) $key);
                }
                $parts[] = $encode($part);
            }
            $pairs[] = ['name' => $name, 'encoded_value' => implode($separator, $parts)];
        }

        return ApiWireParameters::fromEncodedPairs($pairs);
    }

    /**
     * Explicit map mode: arrays are repeated names, objects use bracket
     * notation only when the caller explicitly supplies such names. A
     * separate ordered-pairs representation supports any ordering.
     *
     * @param  array<array-key,mixed>  $values
     */
    public function directQuery(array $values): ApiWireParameters
    {
        $pairs = [];
        foreach ($values as $name => $value) {
            if (! is_string($name)) {
                self::invalid();
            }
            if (is_array($value) && ! array_is_list($value)) {
                self::unsupported();
            }
            foreach (is_array($value) ? $value : [$value] as $part) {
                $pairs[] = ['name' => $name, 'value' => ApiWireParameters::scalar($part)];
            }
        }

        return ApiWireParameters::fromPairs($pairs);
    }

    /** @param array<string,mixed> $definition */
    public function path(array $definition, mixed $value): string
    {
        if (isset($definition['content'])) {
            return rawurlencode($this->content($definition, $value));
        }
        $name = rawurlencode($this->name($definition));
        $style = $definition['style'] ?? 'simple';
        $explode = ($definition['explode'] ?? false) === true;
        if (isset($definition['collectionFormat']) && $definition['collectionFormat'] !== 'csv') {
            $separator = match ($definition['collectionFormat']) {
                'ssv' => '%20',
                'tsv' => '%09',
                'pipes' => '%7C',
                default => self::unsupported(),
            };
            if (! is_array($value) || ! array_is_list($value)) {
                self::unsupported();
            }

            return implode($separator, array_map(static fn (mixed $part): string => rawurlencode(ApiWireParameters::scalar($part)), $value));
        }

        if (! is_array($value)) {
            $part = rawurlencode(ApiWireParameters::scalar($value));

            return match ($style) {
                'simple' => $part,
                'label' => '.'.$part,
                'matrix' => ';'.$name.'='.$part,
                default => self::unsupported(),
            };
        }

        $parts = [];
        $list = array_is_list($value);
        foreach ($value as $key => $part) {
            $part = rawurlencode(ApiWireParameters::scalar($part));
            if (! $list) {
                $key = rawurlencode((string) $key);
                if ($explode) {
                    $parts[] = $key.'='.$part;

                    continue;
                }
                $parts[] = $key;
            } elseif ($style === 'matrix' && $explode) {
                $parts[] = $name.'='.$part;

                continue;
            }
            $parts[] = $part;
        }

        return match ($style) {
            'simple' => implode(',', $parts),
            'label' => '.'.implode($explode ? '.' : ',', $parts),
            'matrix' => $explode ? ';'.implode(';', $parts) : ';'.$name.'='.implode(',', $parts),
            default => self::unsupported(),
        };
    }

    /** @param array<string,mixed> $definition */
    public function header(array $definition, mixed $value): string
    {
        if (isset($definition['content'])) {
            return $this->content($definition, $value);
        }
        if (($definition['style'] ?? 'simple') !== 'simple') {
            self::unsupported();
        }
        if (! is_array($value)) {
            return ApiWireParameters::scalar($value);
        }
        $separator = match ($definition['collectionFormat'] ?? 'csv') {
            'csv' => ',',
            'ssv' => ' ',
            'tsv' => "\t",
            'pipes' => '|',
            default => self::unsupported(),
        };
        $explode = ($definition['explode'] ?? false) === true;
        $parts = [];
        foreach ($value as $key => $part) {
            $part = ApiWireParameters::scalar($part);
            if (! array_is_list($value)) {
                if ($explode) {
                    $parts[] = $key.'='.$part;

                    continue;
                }
                $parts[] = (string) $key;
            }
            $parts[] = $part;
        }

        return implode($separator, $parts);
    }

    /**
     * Cookie style is not an ordinary query string. The connector builds
     * one validated Cookie header after checking credential slot collisions.
     *
     * @param  array<string,mixed>  $definition
     * @return list<array{name:string,value:string}>
     */
    public function cookie(array $definition, mixed $value): array
    {
        $name = $this->name($definition);
        $style = $definition['style'] ?? 'form';
        if (! in_array($style, ['form', 'cookie'], true)) {
            self::unsupported();
        }
        $encode = static fn (mixed $v): string => $style === 'cookie'
            ? ApiWireParameters::scalar($v) : rawurlencode(ApiWireParameters::scalar($v));
        if (isset($definition['content'])) {
            return [['name' => $name, 'value' => $encode($this->content($definition, $value))]];
        }
        if (! is_array($value)) {
            return [['name' => $name, 'value' => $encode($value)]];
        }
        if (($definition['explode'] ?? true) !== true) {
            self::unsupported(); // Cookie comma-delimited values are not interoperable.
        }
        $pairs = [];
        foreach ($value as $key => $part) {
            $pairs[] = ['name' => array_is_list($value) ? $name : (string) $key, 'value' => $encode($part)];
        }

        return $pairs;
    }

    /** @param array<string,mixed> $definition */
    private function name(array $definition): string
    {
        if (! is_string($definition['name'] ?? null) || $definition['name'] === '') {
            self::invalid();
        }

        return $definition['name'];
    }

    /** @param array<string,mixed> $definition */
    private function content(array $definition, mixed $value): string
    {
        $content = $definition['content'];
        if (! is_array($content) || count($content) !== 1 || ! is_string($type = array_key_first($content))) {
            self::unsupported();
        }
        if ($type === 'application/json' || str_ends_with($type, '+json')) {
            try {
                return json_encode($value, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION);
            } catch (\JsonException) {
                self::invalid();
            }
        }

        return ApiWireParameters::scalar($value);
    }

    private static function encodeQueryValue(string $value, bool $reserved): string
    {
        $encoded = rawurlencode($value);
        if (! $reserved) {
            return $encoded;
        }

        // RFC 3986 reserved expansion does not permit query delimiters,
        // fragment boundaries, bracket ambiguity or unescaped plus.
        return strtr($encoded, [
            '%3A' => ':', '%2F' => '/', '%3F' => '?', '%40' => '@', '%21' => '!',
            '%24' => '$', '%27' => "'", '%28' => '(', '%29' => ')', '%2A' => '*',
            '%2C' => ',', '%3B' => ';', '%3D' => '=',
        ]);
    }

    private static function unsupported(): never
    {
        throw new OutboundRequestException('unsupported_parameter_serialization', 'This parameter representation needs explicit wire values; use the direct request mode.', [], true);
    }

    private static function invalid(): never
    {
        throw new OutboundRequestException('invalid_input', 'API parameter value is invalid.', [], true);
    }
}
