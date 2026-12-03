<?php

namespace App\Infrastructure\Connectors\GenericRest;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use Illuminate\Support\Facades\Crypt;
use RuntimeException;
use Throwable;

/** Exact target, origin and authentication configuration custody. */
final class GenericRestTargetVault
{
    /** @return array<string,mixed> */
    private function identity(Target $target, GenericRestTargetConfig $config): array
    {
        if ($target->connector_type !== GenericRestTargetConfig::TYPE || (string) $target->getKey() !== $config->target_record_id) {
            throw new RuntimeException('REST credential Target binding is invalid.');
        }

        return [
            'v' => 1, 'purpose' => GenericRestTargetConfig::PURPOSE,
            'target_record_id' => (string) $target->getKey(), 'target_id' => $target->target_id,
            'connector_type' => $target->connector_type, 'base_url' => $config->base_url,
            'binding_id' => $config->binding_id, 'auth_mode' => $config->auth_mode,
            'auth_options' => $config->auth_options,
        ];
    }

    /** @param array<array-key,mixed> $bindings */
    public function seal(Target $target, GenericRestTargetConfig $config, #[\SensitiveParameter] array $bindings): string
    {
        RestAuthentication::fromBindings($bindings);

        return Crypt::encryptString(json_encode([...$this->identity($target, $config), 'bindings' => $bindings], JSON_THROW_ON_ERROR));
    }

    public function open(Target $target, GenericRestTargetConfig $config, ?TargetCredential $credential): RestAuthentication
    {
        $identity = $this->identity($target, $config);
        if ($config->auth_mode === 'none') {
            return RestAuthentication::fromBindings([]);
        }
        if ($credential === null || (string) $credential->target_record_id !== $config->target_record_id
            || $credential->connector_type !== GenericRestTargetConfig::TYPE
            || $credential->purpose !== GenericRestTargetConfig::PURPOSE || $credential->owner_user_id !== null) {
            throw new RuntimeException('REST credential is unavailable.');
        }
        try {
            $payload = json_decode(Crypt::decryptString((string) $credential->encrypted_payload), true, flags: JSON_THROW_ON_ERROR);
        } catch (Throwable) {
            throw new RuntimeException('REST credential cannot be decrypted.');
        }
        foreach ($identity as $key => $value) {
            if (($payload[$key] ?? null) !== $value) {
                throw new RuntimeException('REST credential binding changed.');
            }
        }
        if (! is_array($payload['bindings'] ?? null)) {
            throw new RuntimeException('REST credential material is invalid.');
        }

        return RestAuthentication::fromBindings($payload['bindings']);
    }
}
