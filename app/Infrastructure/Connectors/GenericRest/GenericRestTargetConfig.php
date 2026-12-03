<?php

namespace App\Infrastructure\Connectors\GenericRest;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use Illuminate\Database\Eloquent\Model;

/**
 * @property string $target_record_id
 * @property string $base_url
 * @property string $auth_mode
 * @property array<string,mixed> $auth_options
 * @property string $binding_id
 * @property ?string $spec_url
 * @property ?string $spec_document
 * @property list<string> $reference_origins
 * @property ?string $probe_path
 */
final class GenericRestTargetConfig extends Model
{
    public const TYPE = 'generic_rest';

    public const PURPOSE = 'rest_api_auth';

    protected $table = 'generic_rest_target_configs';

    protected $primaryKey = 'target_record_id';

    public $incrementing = false;

    protected $keyType = 'string';

    protected $fillable = [
        'target_record_id', 'base_url', 'auth_mode', 'auth_options', 'binding_id',
        'spec_url', 'spec_document', 'reference_origins', 'probe_path',
    ];

    protected $hidden = ['spec_document'];

    protected function casts(): array
    {
        return ['auth_options' => 'array', 'reference_origins' => 'array', 'spec_document' => 'encrypted'];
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

    public function catalogRevision(): string
    {
        return hash('sha256', json_encode([
            $this->spec_url, $this->getRawOriginal('spec_document'), $this->reference_origins,
        ], JSON_THROW_ON_ERROR));
    }
}
