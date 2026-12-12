<?php

namespace App\Infrastructure\Http\Api;

use App\Support\JsonFidelity;
use stdClass;
use Symfony\Component\Yaml\Exception\ParseException;
use Symfony\Component\Yaml\Yaml;

/**
 * Typed descriptive view of an already accepted document. Keep the native
 * parser's decisions separate from JSON's object shape and exact numbers.
 * Only otherwise ambiguous objects and lossy numbers need special values.
 */
final readonly class OpenApiDocumentRepresentation
{
    /** @param array<string,mixed> $evidence */
    private function __construct(public mixed $value, public array $evidence = []) {}

    /** @param list<string> $secrets */
    public static function fromParsed(string $source, mixed $native, bool $json, int $depth, array $secrets = []): self
    {
        // JSON reuses the exact-token scanner and needs at most one additional
        // typed decode. YAML restores map shape through its supported parser.
        $fidelity = $json ? JsonFidelity::inspectAssociative($source, $native, $depth) : null;
        if ($fidelity !== null) {
            if ($fidelity['round_trips']) {
                return new self($native);
            }
            if (! $fidelity['inspection_complete']) {
                return new self($native, ['inspection_incomplete' => true, 'native_projection_only' => true]);
            }
            $typed = $fidelity['value'];
        } else {
            try {
                $typed = Yaml::parse($source, Yaml::PARSE_OBJECT_FOR_MAP);
            } catch (ParseException) {
                return new self($native, ['inspection_incomplete' => true, 'native_projection_only' => true]);
            }
        }
        $changed = false;
        $aligned = true;
        $value = self::combine($native, $typed, $json, $changed, $aligned);
        $evidence = [
            ...(($fidelity['inspection_complete'] ?? true) === false ? ['inspection_incomplete' => true] : []),
            ...(($fidelity['numeric_values_as_strings'] ?? false) ? ['numeric_precision_loss_detected' => true] : []),
            ...(($fidelity['duplicate_members_omitted'] ?? false) ? ['duplicate_members_omitted' => true] : []),
        ];
        if (! $aligned) {
            return new self($native, [...$evidence, 'inspection_incomplete' => true, 'native_projection_only' => true]);
        }

        // The old raw/native inspection has already succeeded. Verify the
        // new descriptive representation under that same protection, but
        // do not turn a presentation-only failure into a new document refusal.
        if ($changed && $secrets !== []) {
            $serialized = json_encode($value);
            if ($serialized === false || ApiCredentialEcho::inspectionFailure($serialized, $secrets) !== null) {
                return new self($native, [...$evidence, 'inspection_incomplete' => true, 'native_projection_only' => true]);
            }
        }

        return new self($value, $evidence);
    }

    /**
     * Reuse the shared JSON fidelity scanner. Preserve only ambiguous map
     * containers as objects; ordinary PHP maps remain compatible arrays.
     */
    private static function combine(mixed $native, mixed $typed, bool $json, bool &$changed, bool &$aligned): mixed
    {
        if ($typed instanceof stdClass || is_array($typed)) {
            // Reuse the existing native map through copy-on-write; do
            // not allocate a second array for every ordinary subtree.
            $members = (array) $native;
            $typedMembers = (array) $typed;
            if (! is_array($native) || array_keys($members) !== array_keys($typedMembers)) {
                $aligned = false;

                return $native;
            }
            foreach ($typedMembers as $name => $child) {
                $childChanged = false;
                $next = self::combine($members[$name] ?? null, $child, $json, $childChanged, $aligned);
                if ($childChanged) {
                    $members[$name] = $next;
                    $changed = true;
                }
            }
            if ($typed instanceof stdClass && array_is_list($members)) {
                $changed = true;

                return (object) $members;
            }

            return $members;
        }
        if ($json && (is_int($native) || is_float($native)) && is_string($typed)) {
            $changed = true;

            return new OpenApiDocumentNumber($native, $typed);
        }
        if ($native !== $typed) {
            $aligned = false;
        }

        return $native;
    }

    /** @return array<array-key,mixed>|null */
    public static function members(mixed $value): ?array
    {
        return $value instanceof stdClass ? (array) $value : (is_array($value) ? $value : null);
    }

    /**
     * Keep object shape when rewriting document references.
     *
     * @param  array<array-key,mixed>  $members
     * @return array<array-key,mixed>|stdClass
     */
    public static function withMembers(mixed $source, array $members): array|stdClass
    {
        return $source instanceof stdClass ? (object) $members : $members;
    }

    /** Original native values for control/identity comparisons, never exact strings. */
    public static function native(mixed $value): mixed
    {
        if ($value instanceof OpenApiDocumentNumber) {
            return $value->native;
        }
        $members = self::members($value);
        if ($members === null) {
            return $value;
        }

        return array_map(self::native(...), $members);
    }

    /**
     * Selected descriptive output: preserve map/list shape and exact numeric
     * lexemes. Paths identify converted values, not ordinary source strings.
     *
     * @param  list<list<array-key>>  $numericPaths
     * @param  list<array-key>  $path
     */
    public static function project(mixed $value, array &$numericPaths, array $path = []): mixed
    {
        if ($value instanceof OpenApiDocumentNumber) {
            $numericPaths[] = $path;

            return $value->exact;
        }
        $members = self::members($value);
        if ($members === null) {
            return $value;
        }
        $start = count($numericPaths);
        $object = $value instanceof stdClass || ! array_is_list($members);
        foreach ($members as $key => $child) {
            $path[] = $object ? (string) $key : $key;
            $before = count($numericPaths);
            $next = self::project($child, $numericPaths, $path);
            array_pop($path);
            if (count($numericPaths) !== $before) {
                $members[$key] = $next;
            }
        }

        return count($numericPaths) === $start ? $value : self::withMembers($value, $members);
    }

    /** @param list<list<array-key>> $paths
     * @return array<string,mixed>
     */
    public static function numericEvidence(array $paths): array
    {
        return $paths === [] ? [] : ['numeric_values_as_strings' => true, 'numeric_paths' => $paths];
    }
}
