<?php

namespace App\Domain\Targets;

use DomainException;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

/**
 * @property int|null $owner_user_id
 * @property int $owner_slot
 */
final class TargetCredential extends Model
{
    use HasUlids;

    /** @var list<string> */
    protected $fillable = [
        'target_record_id',
        'connector_type',
        'purpose',
        'owner_user_id',
        'encrypted_payload',
    ];

    /** @var list<string> */
    protected $hidden = ['encrypted_payload'];

    protected $attributes = ['authority_revision' => 0, 'owner_user_id' => null, 'owner_slot' => 0];

    protected function casts(): array
    {
        return ['authority_revision' => 'integer', 'owner_user_id' => 'integer', 'owner_slot' => 'integer'];
    }

    protected static function booted(): void
    {
        self::saving(static function (self $credential): void {
            if ($credential->exists && (
                $credential->isDirty('target_record_id')
                || $credential->isDirty('connector_type')
                || $credential->isDirty('purpose')
                || $credential->isDirty('owner_user_id')
                || $credential->isDirty('owner_slot')
            )) {
                throw new DomainException('Credential identity, connector, purpose and owner cannot be reassigned.');
            }
            if (! $credential->exists) {
                $credential->owner_slot = $credential->owner_user_id ?? 0;
            }
            $target = Target::query()->find($credential->target_record_id);
            if (! $target instanceof Target
                || ! hash_equals((string) $target->connector_type, (string) $credential->connector_type)) {
                throw new DomainException('Credential connector type must match the exact registered Target.');
            }
        });
    }

    /** @param Builder<self> $query */
    public function scopeTargetOwned(Builder $query): void
    {
        $query->whereNull('target_credentials.owner_user_id')->where('target_credentials.owner_slot', 0);
    }

    /**
     * Exact record/material snapshot for in-flight checks.
     * This is not a semantic grant identity; ordinary reseal/refresh may change it.
     */
    public function materialFingerprint(): string
    {
        return hash('sha256', (string) $this->getKey()."\0".(string) $this->encrypted_payload);
    }

    /** Semantic grant identity, independent of ordinary refresh/reseal. */
    public function authorityFingerprint(): string
    {
        return hash('sha256', (string) $this->getKey()."\0".(string) $this->authority_revision);
    }

    /** Exact authority AND material used for a new authenticated dispatch. */
    public function dispatchFingerprint(): string
    {
        return hash('sha256', $this->authorityFingerprint()."\0".$this->materialFingerprint());
    }

    /**
     * Supersede new-work authority on explicit replacement or local revoke
     * intent. Call under the existing Target mutation lock. Do not use for
     * routine material refresh, reseal or outcome settlement.
     */
    public function supersedeAuthority(?string $replacementCiphertext = null): void
    {
        $revision = $this->authority_revision;
        if ($revision === PHP_INT_MAX) {
            throw new DomainException('Credential authority revision cannot advance.');
        }
        $this->forceFill([
            'authority_revision' => $revision + 1,
            ...($replacementCiphertext === null ? [] : ['encrypted_payload' => $replacementCiphertext]),
        ])->save();
    }

    /** @return BelongsTo<Target, $this> */
    public function target(): BelongsTo
    {
        return $this->belongsTo(Target::class, 'target_record_id');
    }
}
