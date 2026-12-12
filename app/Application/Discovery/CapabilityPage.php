<?php

namespace App\Application\Discovery;

use App\Support\OperationDiagnostics;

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
        $nested = is_array($error) ? $error : [];
        $code = $nested['code'] ?? $error;
        $code = is_string($code) ? $code : 'catalog_unavailable';
        $evidence = array_intersect_key($result, array_flip(['diagnostic_reference', 'account_connection_url', 'projection', 'diagnostics']));
        // Existing connector service errors are already projected/sanitized.
        // Some nest their diagnostic reference and action in error, others
        // return a flat error code and diagnostic context.
        foreach (['diagnostic_reference', 'message', 'next_step'] as $key) {
            if (is_string($nested[$key] ?? null)) {
                $evidence[$key] = $nested[$key];
            }
        }
        // HTTP connectors expose only safe resource/representation evidence
        // in the nested failure envelope. Preserve it in progressive discovery.
        if (! isset($evidence['diagnostics']) && is_array($nested['diagnostics'] ?? null)) {
            $failureEvidence = OperationDiagnostics::publicFailureEvidence($nested['diagnostics']);
            if ($failureEvidence !== []) {
                $evidence['diagnostics'] = $failureEvidence;
            }
        }
        $evidence['next_step'] ??= OperationDiagnostics::nextStep($code, (array) ($evidence['diagnostics'] ?? []));

        return new self([], null, false, $code, $evidence);
    }
}
