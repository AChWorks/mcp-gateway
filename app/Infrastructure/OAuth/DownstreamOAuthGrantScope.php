<?php

namespace App\Infrastructure\OAuth;

use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Models\User;
use DomainException;
use Illuminate\Database\Eloquent\Builder as EloquentBuilder;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Facades\DB;

/**
 * Local ownership of a downstream grant, not a remote permission decision.
 * Target-owned and personal grants share the same journal and custody.
 * The caller must still admit the current actor, Target, resource and route.
 */
final readonly class DownstreamOAuthGrantScope
{
    private function __construct(
        public string $targetRecordId,
        public string $targetId,
        public string $connectorType,
        public ?int $ownerUserId,
    ) {}

    public static function forTarget(Target $target): self
    {
        return new self((string) $target->getKey(), $target->target_id, $target->connector_type, null);
    }

    public static function forUser(Target $target, User $user): self
    {
        if (! $target->exists || ! $user->exists || (int) $user->getKey() < 1) {
            throw new DomainException('A personal grant requires a persisted Target and user identity.');
        }

        return new self((string) $target->getKey(), $target->target_id, $target->connector_type, (int) $user->getKey());
    }

    /** @return array{target_record_id:string,owner_user_id:?int,owner_slot:int} */
    public function attributes(): array
    {
        return [
            'target_record_id' => $this->targetRecordId,
            'owner_user_id' => $this->ownerUserId,
            'owner_slot' => $this->ownerUserId ?? 0,
        ];
    }

    /** @return EloquentBuilder<TargetCredential> */
    public function credentials(string $purpose): EloquentBuilder
    {
        return TargetCredential::query()->where('target_record_id', $this->targetRecordId)
            ->where('connector_type', $this->connectorType)->where('purpose', $purpose)
            ->where('owner_slot', $this->ownerUserId ?? 0)
            ->where('owner_user_id', $this->ownerUserId);
    }

    public function matchesCredential(TargetCredential $credential): bool
    {
        return $this->targetRecordId === (string) $credential->target_record_id
            && $this->connectorType === $credential->connector_type
            && $this->ownerUserId === $credential->owner_user_id
            && ($this->ownerUserId ?? 0) === (int) $credential->owner_slot;
    }

    public function matchesJournal(object $record): bool
    {
        return $this->targetRecordId === (string) $record->target_record_id
            && ($record->owner_user_id === null ? null : (int) $record->owner_user_id) === $this->ownerUserId
            && (int) $record->owner_slot === ($this->ownerUserId ?? 0);
    }

    public function flows(): Builder
    {
        return $this->journal(DownstreamOAuthStore::FLOWS);
    }

    public function refreshIntents(): Builder
    {
        return $this->journal(DownstreamOAuthStore::REFRESH_INTENTS);
    }

    public function revocationIntents(): Builder
    {
        return $this->journal(DownstreamOAuthStore::REVOCATION_INTENTS);
    }

    private function journal(string $table): Builder
    {
        return DB::table($table)->where('target_record_id', $this->targetRecordId)
            ->where('owner_slot', $this->ownerUserId ?? 0)
            ->where('owner_user_id', $this->ownerUserId);
    }

    /** @param array<string,mixed> $payload Existing encrypted Target-owned envelopes have no user field. */
    public function matchesEnvelope(array $payload): bool
    {
        return $this->targetRecordId === ($payload['target_record_id'] ?? null)
            && $this->targetId === ($payload['target_id'] ?? null)
            && $this->connectorType === ($payload['connector_type'] ?? null)
            && $this->ownerUserId === ($payload['owner_user_id'] ?? null);
    }

    /** @return array{target_record_id:string,target_id:string,connector_type:string,owner_user_id?:int} */
    public function envelopeIdentity(): array
    {
        return [
            'target_record_id' => $this->targetRecordId,
            'target_id' => $this->targetId,
            'connector_type' => $this->connectorType,
            ...($this->ownerUserId === null ? [] : ['owner_user_id' => $this->ownerUserId]),
        ];
    }
}
