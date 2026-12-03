<?php

namespace App\Infrastructure\OAuth;

use App\Domain\Targets\TargetCredential;

/** Exact admitted material, not authority to execute a domain operation. */
final readonly class DownstreamOAuthGrant
{
    /** @param list<string> $requiredScopes
     * @param  list<string>  $requestedScopes
     */
    public function __construct(
        public TargetCredential $credential,
        public DownstreamOAuthTokens $tokens,
        public int $generation,
        public bool $refreshRequired,
        public bool $reconnectRequired,
        public array $requiredScopes,
        public array $requestedScopes = [],
        public bool $scopeDetailsUnknown = false,
    ) {}
}
