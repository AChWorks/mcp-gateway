<?php

namespace App\Application\Targets;

/**
 * Select a callback handler from the exact persisted state, not caller
 * supplied connector, issuer, target, or code. Selection is not admission:
 * the selected provider must recheck and atomically claim its own flow.
 */
final readonly class TargetOAuthCallbackRouter
{
    public function __construct(private TargetConnectorRegistry $connectors) {}

    public function resolve(string $state): TargetOAuthCallbackHandler
    {
        // Preserve the existing generated opaque state contract.
        if ($state === '' || strlen($state) > 512 || preg_match('/^[A-Za-z0-9_-]+$/D', $state) !== 1) {
            throw new TargetConnectorFailure('The OAuth callback state is invalid.', reason: 'invalid_state');
        }

        $stateHash = hash('sha256', $state);
        $selected = null;
        foreach ($this->connectors->types() as $type) {
            $connector = $this->connectors->forType($type);
            if (! $connector instanceof TargetOAuthCallbackHandler || ! $connector->ownsOAuthState($stateHash)) {
                continue;
            }
            if ($selected !== null) {
                // Never choose arbitrarily or retry through another provider.
                throw new TargetConnectorFailure('The OAuth callback state is ambiguous.', reason: 'invalid_state');
            }
            $selected = $connector;
        }

        return $selected ?? throw new TargetConnectorFailure('The OAuth callback state has expired or was used.', reason: 'invalid_state');
    }
}
