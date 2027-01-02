<?php

namespace App\Infrastructure\Mcp;

use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Http\Api\ApiCredentialEcho;
use App\Infrastructure\Http\OutboundHttpBudget;
use App\Infrastructure\Http\PrivateMcpHttpRoute;
use App\Infrastructure\Http\SafeHttpResponse;
use Closure;
use LogicException;
use Mcp\Schema\Enum\ProtocolVersion;

/**
 * Request-local wire context derived by the owning registered connector.
 * Null authorization means the owning connector explicitly selected no transport authentication.
 * This is never a grant: the connector supplies fresh admission on every send.
 */
final readonly class OutboundMcpConnection
{
    /** @param list<string> $extraSecrets */
    public function __construct(
        public string $resourceUrl,
        private ?string $authorization,
        public string $correlationId,
        public ?LocalSocks5Route $relay = null,
        public ProtocolVersion $protocol = ProtocolVersion::V2026_07_28,
        public ?string $sessionId = null,
        public ?OutboundHttpBudget $httpBudget = null,
        public bool $allowCompletedSse = false,
        public ?OutboundMcpLineChannel $line = null,
        public ?PrivateMcpHttpRoute $privateRoute = null,
        private array $extraSecrets = [],
        private ?Closure $responseObserver = null,
        public bool $verifyCertificate = true,
    ) {}

    public function observeResponse(SafeHttpResponse $response): void
    {
        if ($this->responseObserver !== null) {
            ($this->responseObserver)($response);
        }
    }

    public function authorizationHeader(): ?string
    {
        return $this->authorization;
    }

    public function using(ProtocolVersion $protocol, ?string $sessionId = null): self
    {
        return new self($this->resourceUrl, $this->authorization, $this->correlationId, $this->relay, $protocol, $sessionId, $this->httpBudget, $this->allowCompletedSse, $this->line, $this->privateRoute, $this->extraSecrets, $this->responseObserver, $this->verifyCertificate);
    }

    /**
     * Exact known connection-secret replacement for application/diagnostic
     * projections, never for the wire payload. JSON objects become arrays
     * only at this projection boundary.
     */
    public function redactSecrets(mixed $value, bool $preserveObjects = false): mixed
    {
        return self::redactValue($value, $this->secrets(), $preserveObjects);
    }

    /**
     * Loss-aware projection of remote JSON. Redact values but omit affected
     * member names rather than rename them: renaming can collide with another
     * real member. Counts describe loss without exposing sensitive paths.
     * A caller owning a fresh result can opt into reusing its object graph
     * when there are no known secrets, instead of cloning an identical tree.
     * Other callers retain independent projected objects.
     *
     * @return array{value:mixed,redacted_values:int,omitted_members:int}
     */
    public function projectSecrets(mixed $value, bool $reuseSecretFreeValue = false): array
    {
        $loss = ['redacted_values' => 0, 'omitted_members' => 0];
        $secrets = $this->secrets();
        $projected = $reuseSecretFreeValue && $secrets === []
            ? $value : self::redactValue($value, $secrets, true, $loss);

        return ['value' => $projected, ...$loss];
    }

    /** Exact original JSON may be returned only after inspecting all serialized tokens. */
    public function canExposeJson(string $json): bool
    {
        return ApiCredentialEcho::project($json, ApiCredentialEcho::matchKeys($this->secrets()))['complete'];
    }

    /** @return list<string> */
    private function secrets(): array
    {
        $token = is_string($this->authorization) && str_starts_with($this->authorization, 'Bearer ') ? substr($this->authorization, 7) : '';
        $secrets = array_values(array_filter([$this->authorization, $token, $this->sessionId, ...$this->extraSecrets],
            static fn (?string $secret): bool => $secret !== null && $secret !== ''));
        usort($secrets, static fn (string $left, string $right): int => strlen($right) <=> strlen($left));

        return $secrets;
    }

    /**
     * @param  list<string>  $secrets
     * @param  array{redacted_values:int,omitted_members:int}|null  $loss
     */
    private static function redactValue(mixed $value, array $secrets, bool $preserveObjects, ?array &$loss = null): mixed
    {
        if (is_string($value)) {
            if ($loss !== null) {
                // Count matches even when the fixed marker equals the result.
                // Simultaneous replacement avoids reprocessing our own marker.
                if (self::containsSecret($value, $secrets)) {
                    $loss['redacted_values']++;

                    return strtr($value, array_fill_keys($secrets, '[redacted]'));
                }

                return $value;
            }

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
            if ($loss !== null) {
                // PHP converts numeric JSON object keys to integers when
                // extracting members. They are still names, not list indices.
                if (($object || is_string($key)) && self::containsSecret((string) $key, $secrets)) {
                    $loss['omitted_members']++;

                    continue;
                }
                $safeKey = $key;
            } else {
                $safeKey = is_string($key) ? str_replace($secrets, '[redacted]', $key) : $key;
            }
            $result[$safeKey] = self::redactValue($item, $secrets, $preserveObjects, $loss);
        }

        return $object && $preserveObjects ? (object) $result : $result;
    }

    /** @param list<string> $secrets */
    private static function containsSecret(string $value, array $secrets): bool
    {
        foreach ($secrets as $secret) {
            if (str_contains($value, $secret)) {
                return true;
            }
        }

        return false;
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
