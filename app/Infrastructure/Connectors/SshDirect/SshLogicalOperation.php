<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshTargetConnectionException;
use App\Domain\Targets\Target;
use App\Models\User;
use Closure;

/**
 * Invocation-local rate accounting, NOT an authorization grant. A caller
 * explicitly composes native stages using one actor/immutable Target and
 * declared rate lanes. Every stage still uses its normal native guards.
 */
final class SshLogicalOperation
{
    private bool $open = true;

    /** @var array<string,true> */
    private array $reserved = [];

    /** @var array<string,SshTargetConnectionException> */
    private array $unconfirmed = [];

    /** @param list<SshRateLane> $lanes */
    private function __construct(
        private readonly string $actorId,
        private readonly string $targetRecordId,
        private readonly array $lanes,
    ) {}

    private function __clone() {}

    /**
     * @template TResult
     *
     * @param  list<SshRateLane>  $lanes
     * @param  Closure(self):TResult  $operation
     * @return TResult
     */
    public static function run(User $actor, Target $target, array $lanes, Closure $operation): mixed
    {
        $scope = new self((string) $actor->getKey(), (string) $target->getKey(), $lanes);
        try {
            return $operation($scope);
        } finally {
            $scope->open = false;
        }
    }

    /** @param list<SshRateLane> $lanes */
    public function reserve(string $actorId, string $targetRecordId, array $lanes, OperationalSettings $settings): void
    {
        if (! $this->open || $actorId !== $this->actorId || $targetRecordId !== $this->targetRecordId) {
            throw new SshTargetConnectionException('admission_unavailable');
        }
        $needed = [];
        foreach ($lanes as $lane) {
            if (! in_array($lane, $this->lanes, true)) {
                throw new SshTargetConnectionException('admission_unavailable');
            }
            if (isset($this->unconfirmed[$lane->value])) {
                throw $this->unconfirmed[$lane->value];
            }
            if (! isset($this->reserved[$lane->value])) {
                $needed[] = $lane;
            }
        }
        if ($needed === []) {
            return;
        }
        try {
            SshOperationRate::admit($targetRecordId, $needed, $settings);
        } catch (SshTargetConnectionException $exception) {
            if ($exception->reason === 'admission_unavailable') {
                // A backend may have persisted some/all reservations without
                // confirmation. Never reserve that lane again in this same
                // invocation after an uncertain write.
                foreach ($needed as $lane) {
                    $this->unconfirmed[$lane->value] = $exception;
                }
            }
            throw $exception;
        }
        foreach ($needed as $lane) {
            $this->reserved[$lane->value] = true;
        }
    }
}
