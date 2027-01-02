<?php

namespace App\Infrastructure\Connectors\GenericRest;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use Illuminate\Database\Eloquent\Model;

/**
 * @property string $target_record_id
 * @property int|null $openapi_timeout_seconds
 * @property bool $verify_tls
 * @property bool $spec_verify_tls
 * @property string $base_url
 * @property string $auth_mode
 * @property array<string,mixed> $auth_options
 * @property string $binding_id
 * @property ?string $spec_url
 * @property ?string $spec_document
 * @property ?string $spec_entrypoint
 * @property ?array<string,string> $spec_bundle
 * @property ?array<string,mixed> $document_auth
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
        'target_record_id', 'base_url', 'verify_tls', 'spec_verify_tls', 'openapi_timeout_seconds', 'auth_mode', 'auth_options', 'binding_id',
        'spec_url', 'spec_document', 'spec_entrypoint', 'spec_bundle', 'document_auth', 'reference_origins', 'probe_path',
    ];

    protected $hidden = ['spec_document', 'spec_bundle', 'document_auth'];

    protected function casts(): array
    {
        return ['verify_tls' => 'boolean', 'spec_verify_tls' => 'boolean', 'openapi_timeout_seconds' => 'integer', 'auth_options' => 'array', 'reference_origins' => 'array', 'spec_document' => 'encrypted', 'spec_bundle' => 'encrypted:array', 'document_auth' => 'encrypted:array'];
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

    public function usesApiDocumentAuth(): bool
    {
        return ($this->document_auth['source'] ?? null) === 'api_credentials';
    }

    public function catalogRevision(): string
    {
        return hash('sha256', json_encode([
            // Keep existing document identities stable when the secure defaults apply.
            ...($this->verify_tls === false ? ['unverified_api'] : []),
            ...($this->spec_verify_tls === false ? ['unverified_document'] : []),
            ...($this->openapi_timeout_seconds !== null ? [$this->openapi_timeout_seconds] : []),
            $this->spec_url, $this->getRawOriginal('spec_document'), $this->spec_entrypoint,
            $this->getRawOriginal('spec_bundle'), $this->getRawOriginal('document_auth'), $this->reference_origins,
        ], JSON_THROW_ON_ERROR));
    }
}
