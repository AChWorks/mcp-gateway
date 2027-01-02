<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use Illuminate\Database\Eloquent\Model;

/** @property string $target_record_id
 * @property string $endpoint_url
 * @property bool $verify_tls
 * @property string $auth_mode
 * @property string $binding_id
 * @property string $transport
 * @property ?string $ssh_target_record_id
 * @property ?string $ssh_binding
 * @property ?array<string,mixed> $private_service
 */
final class GenericMcpTargetConfig extends Model
{
    public const TYPE = 'generic_mcp';

    public const PURPOSE = 'generic_mcp_bearer';

    protected $table = 'generic_mcp_target_configs';

    protected $primaryKey = 'target_record_id';

    public $incrementing = false;

    protected $keyType = 'string';

    protected $attributes = ['transport' => 'https', 'verify_tls' => true];

    protected $fillable = ['target_record_id', 'endpoint_url', 'verify_tls', 'auth_mode', 'binding_id',
        'transport', 'ssh_target_record_id', 'ssh_binding', 'private_service'];

    protected $hidden = ['ssh_binding', 'private_service'];

    protected function casts(): array
    {
        // Launcher arguments can contain operator-sensitive configuration.
        // Never include their plaintext in generic model serialization.
        return ['private_service' => 'encrypted:array', 'verify_tls' => 'boolean'];
    }

    public function isPrivate(): bool
    {
        return $this->transport !== 'https';
    }

    public function service(): PrivateMcpService
    {
        $service = PrivateMcpService::fromArray($this->private_service ?? []);
        if ($service->transport !== $this->transport || ($service->endpoint ?? '') !== $this->endpoint_url) {
            throw new \InvalidArgumentException('Inconsistent private MCP service identity.');
        }

        return $service;
    }

    public function sameService(self $other): bool
    {
        return $this->transport === $other->transport
            && $this->verify_tls === $other->verify_tls
            && $this->ssh_target_record_id === $other->ssh_target_record_id
            && $this->ssh_binding === $other->ssh_binding
            && $this->getRawOriginal('private_service') === $other->getRawOriginal('private_service');
    }

    public static function forTarget(Target $target): ?self
    {
        return self::query()->find($target->getKey());
    }

    public static function credential(Target $target): ?TargetCredential
    {
        return TargetCredential::query()->targetOwned()->where('target_record_id', $target->getKey())
            ->where('connector_type', self::TYPE)->where('purpose', self::PURPOSE)->first();
    }
}
