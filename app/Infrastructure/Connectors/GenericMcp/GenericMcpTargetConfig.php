<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use Illuminate\Database\Eloquent\Model;

/** @property string $target_record_id
 * @property string $endpoint_url
 * @property string $auth_mode
 * @property string $binding_id
 */
final class GenericMcpTargetConfig extends Model
{
    public const TYPE = 'generic_mcp';

    public const PURPOSE = 'generic_mcp_bearer';

    protected $table = 'generic_mcp_target_configs';

    protected $primaryKey = 'target_record_id';

    public $incrementing = false;

    protected $keyType = 'string';

    protected $fillable = ['target_record_id', 'endpoint_url', 'auth_mode', 'binding_id'];

    public static function forTarget(Target $target): ?self
    {
        return self::query()->find($target->getKey());
    }

    public static function credential(Target $target): ?TargetCredential
    {
        return TargetCredential::query()->where('target_record_id', $target->getKey())
            ->where('connector_type', self::TYPE)->where('purpose', self::PURPOSE)->first();
    }
}
