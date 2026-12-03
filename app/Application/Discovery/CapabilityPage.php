<?php

namespace App\Application\Discovery;

/** A single provider page; no implicit assertion of global completeness. */
final readonly class CapabilityPage
{
    /**
     * @param  list<array<string,mixed>>  $items
     * @param  array<string,mixed>  $evidence
     */
    public function __construct(
        public array $items,
        public ?string $next,
        public bool $complete = true,
        public string $status = 'available',
        public array $evidence = [],
    ) {}

    /** @param array<string,mixed> $result */
    public static function failure(array $result): self
    {
        $error = $result['error'] ?? 'catalog_unavailable';
        if (is_array($error)) {
            $error = $error['code'] ?? 'catalog_unavailable';
        }

        return new self([], null, false, is_string($error) ? $error : 'catalog_unavailable',
            array_intersect_key($result, array_flip(['diagnostic_reference', 'account_connection_url', 'projection', 'diagnostics'])));
    }
}
