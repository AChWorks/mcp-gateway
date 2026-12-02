<?php

namespace App\Infrastructure\Mcp;

use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Http\OutboundHttpBudget;
use LogicException;
use Mcp\Schema\Enum\ProtocolVersion;

/**
 * Request-local wire context derived by the owning registered connector.
 * Null authorization means the owning connector explicitly selected no transport authentication.
 * This is never a grant: the connector supplies fresh admission on every send.
 */
final readonly class OutboundMcpConnection
{
    public function __construct(
        public string $resourceUrl,
        private ?string $authorization,
        public string $correlationId,
        public ?LocalSocks5Route $relay = null,
        public ProtocolVersion $protocol = ProtocolVersion::V2026_07_28,
        public ?string $sessionId = null,
        public ?OutboundHttpBudget $httpBudget = null,
        public bool $allowCompletedSse = false,
    ) {}

    public function authorizationHeader(): ?string
    {
        return $this->authorization;
    }

    public function using(ProtocolVersion $protocol, ?string $sessionId = null): self
    {
        return new self($this->resourceUrl, $this->authorization, $this->correlationId, $this->relay, $protocol, $sessionId, $this->httpBudget, $this->allowCompletedSse);
    }

    /**
     * Exact known connection-secret replacement for application/diagnostic
     * projections, never for the wire payload. JSON objects become arrays
     * only at this projection boundary.
     */
    public function redactSecrets(mixed $value, bool $preserveObjects = false): mixed
    {
        $token = is_string($this->authorization) && str_starts_with($this->authorization, 'Bearer ') ? substr($this->authorization, 7) : '';
        $secrets = array_values(array_filter([$this->authorization, $token, $this->sessionId],
            static fn (?string $secret): bool => $secret !== null && $secret !== ''));
        usort($secrets, static fn (string $left, string $right): int => strlen($right) <=> strlen($left));

        return self::redactValue($value, $secrets, $preserveObjects);
    }

    /** @param list<string> $secrets */
    private static function redactValue(mixed $value, array $secrets, bool $preserveObjects): mixed
    {
        if (is_string($value)) {
            return str_replace($secrets, '[redacted]', $value);
        }
        $object = $value instanceof \stdClass;
        if ($object) {
            $value = get_object_vars($value);
        }
        if (! is_array($value)) {
            return $value;
        }
        $result = [];
        foreach ($value as $key => $item) {
            $safeKey = is_string($key) ? str_replace($secrets, '[redacted]', $key) : $key;
            $result[$safeKey] = self::redactValue($item, $secrets, $preserveObjects);
        }

        return $object && $preserveObjects ? (object) $result : $result;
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
