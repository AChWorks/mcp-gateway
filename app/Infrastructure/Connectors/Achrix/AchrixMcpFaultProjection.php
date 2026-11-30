<?php

namespace App\Infrastructure\Connectors\Achrix;

use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpTransport;

/**
 * Existing #257 AChrix error receipt contract, opt-in only by an owning
 * connector after establishing that product contract. This is not connector
 * registration, account linking, or generic trust in tool error text.
 */
final class AchrixMcpFaultProjection
{
    /** @param array<string, mixed> $result */
    public function __invoke(array $result, bool $mutationRisk, string $authorization): OutboundMcpFailure
    {
        $text = $result['content'][0]->text ?? null;
        $fault = is_string($text) ? json_decode($text, true, 16) : null;
        $fault = is_array($fault) ? $fault : [];

        // AChrix Bridge supplies an explicitly product-approved safe
        // projection here, not a wire-inferred effect status. Missing or
        // invalid provider evidence is always unknown after dispatch.
        $outcome = $fault['outcome'] ?? null;
        if (! in_array($outcome, ['not_executed', 'not_committed', 'succeeded', 'unknown'], true)) {
            $outcome = 'unknown';
        }

        $details = ['mutation_risk' => $mutationRisk];
        foreach (['code' => 'source_code', 'message' => 'source_message', 'action' => 'source_action'] as $key => $detail) {
            if (is_string($fault[$key] ?? null)
                && strlen($fault[$key]) <= ($key === 'code' ? 64 : 512)
                && preg_match('/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/', $fault[$key]) !== 1) {
                $details[$detail] = OutboundMcpTransport::redactText($fault[$key], $authorization);
            }
        }

        return new OutboundMcpFailure(
            'downstream_tool_error', $outcome, 'operation',
            'Downstream MCP reported an application tool failure.',
            $details,
            OutboundMcpTransport::safeId($fault['reference'] ?? null, $authorization, 256),
            OutboundMcpTransport::safeId($fault['request_id'] ?? null, $authorization),
        );
    }
}
