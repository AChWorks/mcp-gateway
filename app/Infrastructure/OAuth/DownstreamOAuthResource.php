<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Http\OAuthEndpoint;

/** Discovered candidate; it is not an authorization or approval to send credentials. */
final readonly class DownstreamOAuthResource
{
    /**
     * @param  non-empty-list<string>  $issuers
     * @param  list<string>|null  $scopes
     */
    public function __construct(
        public string $endpoint,
        public string $resource,
        public OAuthEndpoint $metadata,
        public array $issuers,
        public ?array $scopes,
    ) {}
}
