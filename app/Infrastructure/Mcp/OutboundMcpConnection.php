<?php

namespace App\Infrastructure\Mcp;

use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use LogicException;
use Mcp\Schema\Enum\ProtocolVersion;

/**
 * Request-local wire context derived by the owning registered connector.
 * This is never a grant: the connector supplies fresh admission on every send.
 */
final readonly class OutboundMcpConnection
{
    public function __construct(
        public string $resourceUrl,
        private string $authorization,
        public string $correlationId,
        public ?LocalSocks5Route $relay = null,
        public ProtocolVersion $protocol = ProtocolVersion::V2026_07_28,
        public ?string $sessionId = null,
    ) {}

    public function authorizationHeader(): string
    {
        return $this->authorization;
    }

    public function using(ProtocolVersion $protocol, ?string $sessionId = null): self
    {
        return new self($this->resourceUrl, $this->authorization, $this->correlationId, $this->relay, $protocol, $sessionId);
    }

    /** @return array<string, mixed> */
    public function __debugInfo(): array
    {
        return ['protocol' => $this->protocol->value, 'authorization' => '[redacted]', 'session' => '[redacted]'];
    }

    public function __serialize(): array
    {
        throw new LogicException('A downstream MCP connection may not be serialized.');
    }
}
