<?php

namespace App\Application\Targets;

/**
 * Optional callback capability of a code-registered Target connector.
 * Lookup is read-only. Only the owning provider may claim the flow,
 * validate its issuer/binding and exchange the authorization code.
 */
interface TargetOAuthCallbackHandler
{
    public function ownsOAuthState(string $stateHash): bool;

    public function completeOAuthCallback(string $state, ?string $code, ?string $issuer, ?string $error): TargetOAuthCallbackResult;

    public function oauthCallbackDiagnosticOperation(): string;
}
