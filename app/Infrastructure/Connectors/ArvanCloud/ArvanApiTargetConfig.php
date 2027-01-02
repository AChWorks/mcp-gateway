<?php

namespace App\Infrastructure\Connectors\ArvanCloud;

use App\Domain\Targets\Target;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * @property int|null $openapi_timeout_seconds
 * @property bool $verify_tls
 * @property bool $spec_verify_tls
 */
final class ArvanApiTargetConfig extends Model
{
    use HasUlids;

    protected $casts = ['verify_tls' => 'boolean', 'spec_verify_tls' => 'boolean', 'openapi_timeout_seconds' => 'integer'];

    protected $table = 'arvan_api_target_configs';

    /** @var list<string> */
    protected $fillable = ['target_record_id', 'base_url', 'verify_tls', 'spec_verify_tls', 'openapi_timeout_seconds', 'spec_url', 'probe_path'];

    /** @return BelongsTo<Target, $this> */
    public function target(): BelongsTo
    {
        return $this->belongsTo(Target::class, 'target_record_id');
    }
}
