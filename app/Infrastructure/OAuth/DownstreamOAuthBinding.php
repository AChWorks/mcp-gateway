<?php

namespace App\Infrastructure\OAuth;

use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Models\User;
use Closure;
use LogicException;

/**
 * Request-local binding from the registered connector's current authority.
 * The lifecycle never chooses an issuer, route, client or actor on its own.
 */
final readonly class DownstreamOAuthBinding
{
    public DownstreamOAuthGrantScope $scope;

    public function __construct(
        public Target $target,
        User $actor,
        public string $purpose,
        public string $resource,
        public string $bindingHash,
        public DownstreamOAuthProvider $provider,
        public DownstreamOAuthRegistration $registration,
        public ?LocalSocks5Route $relay,
        public OutboundHttpBudget $budget,
        private Closure $guard,
        public bool $sendResource = true,
        public ?string $resourceIndicator = null,
        public ?string $webEndpoint = null,
        public bool $verifyCertificate = true,
    ) {
        $this->scope = DownstreamOAuthGrantScope::forUser($target, $actor);
        $registration->assertCompatible($provider);
    }

    /** @return array<string,string> */
    public function resourceParameters(): array
    {
        return $this->sendResource ? ['resource' => $this->resourceIndicator ?? $this->resource] : [];
    }

    public function assertCurrent(): void
    {
        ($this->guard)();
    }

    public function __serialize(): array
    {
        throw new LogicException('A request-local OAuth binding must not be serialized.');
    }

    /** @return array<string,mixed> */
    public function __debugInfo(): array
    {
        return ['target' => $this->scope->targetId, 'binding_hash' => $this->bindingHash, 'registration' => '[redacted]'];
    }
}
