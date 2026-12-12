<?php

namespace App\Infrastructure\Mcp;

use Mcp\Client\Stateless\RequestEnvelope;
use Mcp\Schema\ClientCapabilities;
use Mcp\Schema\Enum\ProtocolVersion;
use Mcp\Schema\Implementation;
use stdClass;

/** Transport-independent JSON-RPC messages; HTTP headers and session/channel ownership stay outside. */
final class OutboundMcpWire
{
    /**
     * @param  array<string,mixed>  $params
     * @return array<string,mixed>
     */
    public static function request(ProtocolVersion $protocol, string $method, array $params, int|string|null $id): array
    {
        $payload = [
            'jsonrpc' => '2.0',
            ...($id === null ? [] : ['id' => $id]),
            'method' => $method,
            ...($params === [] && $id === null ? [] : ['params' => $params === [] ? (object) [] : $params]),
        ];
        if ($protocol->isModern()) {
            $envelope = new RequestEnvelope($protocol, new ClientCapabilities, new Implementation('mcp-gateway', '1'));

            return $envelope->stamp($payload);
        }

        return $payload;
    }

    /**
     * Serialize the SDK-stamped request, retaining only its already validated
     * application arguments exactly when native numeric encoding is lossy.
     * The method, id, name and metadata still come from the normal envelope.
     *
     * @param  array<string,mixed>  $payload
     */
    public static function encodeRequest(array $payload, ?ExactMcpArguments $exact = null): string
    {
        if ($exact === null) {
            return json_encode($payload, JSON_THROW_ON_ERROR);
        }

        $params = $payload['params'] ?? null;
        if (($payload['method'] ?? null) !== 'tools/call' || ! is_array($params)
            || ($params['arguments'] ?? null) !== $exact->native) {
            throw new \LogicException('Exact arguments require a native tool-call envelope.');
        }
        unset($params['arguments'], $payload['params']);
        $root = json_encode((object) $payload, JSON_THROW_ON_ERROR);
        $members = json_encode((object) $params, JSON_THROW_ON_ERROR);

        // Only append a known object member to native-encoded objects.
        return substr($root, 0, -1).',"params":'.substr($members, 0, -1)
            .($params === [] ? '' : ',').'"arguments":'.$exact->json.'}}';
    }

    /** @param array<string,mixed> $details */
    public static function response(mixed $wire, int|string $id, array $details = []): stdClass
    {
        if (! $wire instanceof stdClass) {
            throw self::invalid('invalid_response_json', $details);
        }
        if (($wire->jsonrpc ?? null) !== '2.0' || ($wire->id ?? null) !== $id
            || property_exists($wire, 'result') === property_exists($wire, 'error')) {
            throw self::invalid('invalid_rpc_envelope', $details);
        }
        if (property_exists($wire, 'error')) {
            if (! $wire->error instanceof stdClass || ! is_int($wire->error->code ?? null)
                || ! is_string($wire->error->message ?? null)) {
                throw self::invalid('invalid_rpc_envelope', $details);
            }
        } elseif (! $wire->result instanceof stdClass) {
            throw self::invalid('invalid_rpc_result', $details);
        }

        return $wire;
    }

    /** @param array<string,mixed> $details */
    private static function invalid(string $reason, array $details): OutboundMcpFailure
    {
        return new OutboundMcpFailure($reason, 'unknown', 'response',
            'Downstream MCP message is invalid or incompatible.', ['request_not_sent' => false, ...$details]);
    }
}
