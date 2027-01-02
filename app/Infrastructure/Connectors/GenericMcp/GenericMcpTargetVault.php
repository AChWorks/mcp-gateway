<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use Illuminate\Support\Facades\Crypt;
use RuntimeException;
use Throwable;

/** Exact stored Target and endpoint binding; never rebind an existing token. */
final class GenericMcpTargetVault
{
    public static function validToken(string $token): bool
    {
        // RFC 6750 bearer syntax. The existing inbound/request budgets own size.
        return preg_match('/^[A-Za-z0-9._~+\/-]+={0,}$/D', $token) === 1;
    }

    /** @return array<string,mixed> */
    private function identity(Target $target, GenericMcpTargetConfig $config): array
    {
        if ($target->connector_type !== GenericMcpTargetConfig::TYPE
            || (string) $target->getKey() !== $config->target_record_id
            || $config->auth_mode !== 'bearer') {
            throw new RuntimeException('MCP credential binding is invalid.');
        }

        return [
            'v' => 1, 'purpose' => GenericMcpTargetConfig::PURPOSE,
            'target_record_id' => (string) $target->getKey(),
            'target_id' => $target->target_id,
            'connector_type' => $target->connector_type,
            'endpoint_url' => $config->endpoint_url,
            'binding_id' => $config->binding_id,
            ...($config->verify_tls ? [] : ['verify_tls' => false]),
            ...($config->isPrivate() ? ['transport' => $config->transport,
                'ssh_target_record_id' => $config->ssh_target_record_id, 'ssh_binding' => $config->ssh_binding,
                'service' => hash('sha256', json_encode($config->service()->toArray(), JSON_THROW_ON_ERROR))] : []),
        ];
    }

    public function seal(Target $target, GenericMcpTargetConfig $config, string $token): string
    {
        if (! self::validToken($token)) {
            throw new RuntimeException('MCP bearer token format is invalid.');
        }

        return Crypt::encryptString(json_encode([
            ...$this->identity($target, $config), 'token' => $token,
        ], JSON_THROW_ON_ERROR));
    }

    public function open(Target $target, GenericMcpTargetConfig $config, TargetCredential $credential): string
    {
        $identity = $this->identity($target, $config);
        if ((string) $credential->target_record_id !== (string) $target->getKey()
            || $credential->connector_type !== GenericMcpTargetConfig::TYPE
            || $credential->purpose !== GenericMcpTargetConfig::PURPOSE) {
            throw new RuntimeException('MCP credential binding is invalid.');
        }
        try {
            $payload = json_decode(Crypt::decryptString((string) $credential->encrypted_payload), true, 16, JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            throw new RuntimeException('MCP credential cannot be decrypted.');
        }
        if (($payload['verify_tls'] ?? true) !== $config->verify_tls) {
            throw new RuntimeException('MCP credential binding is invalid.');
        }
        foreach ($identity as $key => $value) {
            if (($payload[$key] ?? null) !== $value) {
                throw new RuntimeException('MCP credential binding is invalid.');
            }
        }
        $token = $payload['token'] ?? null;
        if (! is_string($token) || ! self::validToken($token)) {
            throw new RuntimeException('MCP bearer credential is invalid.');
        }

        return $token;
    }
}
