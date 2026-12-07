<?php

namespace App\Application\Batch;

use App\Application\Access\AccessControl;
use App\Application\Operations\OperationalSettings;
use App\Domain\Targets\Target;
use App\Infrastructure\Activity\ActivityAttribution;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Models\User;
use App\Support\DatabaseReservationExpiry;
use App\Support\OperationDiagnostics;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Throwable;

/**
 * Database-coordinated worker. Claim is durable before any remote operation;
 * a retired claim is blocked only when no effect admission is proven;
 * otherwise retain an honest unknown outcome, NEVER an auto replay.
 * Multiple CLI worker processes can claim independently authorized children concurrently.
 */
final readonly class TargetBatchWorker
{
    public function __construct(
        private BatchProviderResolver $providers,
        private DeferredBatchAuthority $authority,
        private TargetBatchBinding $bindings,
        private AccessControl $access,
        private ActivityRecorder $activity,
        private OperationalSettings $settings,
        private TargetBatchJournal $journal,
    ) {}

    /** @return array<string,mixed>|null A single durable child attempt, or idle */
    public function workOnce(): ?array
    {
        // Persisted round-robin fairness across runnable parent Batches.
        // A successful claim moves its Batch to the end using a strictly
        // increasing turn allocated under the existing global admission lock.
        // Bounded keyset pages avoid holding an unbuffered DB cursor while
        // issuing nested transactional/row-lock queries.
        // Re-fetch from the beginning when a different worker moved a
        // pre-lock candidate. A stale parent must never spend the next
        // admission slot ahead of its siblings. Bound contention rescans to
        // the already-configured global active budget; a later invocation
        // can retry if contention persists, without spinning indefinitely.
        // A committed expiry that opens previously denied capacity is real
        // progress, not contention: reselect fair order without charging
        // that existing contention budget.
        $limits = $this->settings->batchLimits();
        $rescanLimit = $limits['global_active'];
        for ($rescan = 0; $rescan <= $rescanLimit;) {
            $stale = false;
            $globalBlocked = false;
            $blockedActors = [];
            $afterTurn = null;
            $afterCreatedAt = null;
            $afterId = null;
            do {
                $query = DB::table('target_batches')
                    ->whereIn('status', ['queued', 'running', 'cancel_requested']);
                if ($afterId !== null) {
                    $query->where(static function ($page) use ($afterTurn, $afterCreatedAt, $afterId): void {
                        $page->where('last_dispatch_turn', '>', $afterTurn)
                            ->orWhere(static function ($sameTurn) use ($afterTurn, $afterCreatedAt): void {
                                $sameTurn->where('last_dispatch_turn', $afterTurn)
                                    ->where('created_at', '>', $afterCreatedAt);
                            })
                            ->orWhere(static function ($sameTime) use ($afterTurn, $afterCreatedAt, $afterId): void {
                                $sameTime->where('last_dispatch_turn', $afterTurn)
                                    ->where('created_at', $afterCreatedAt)->where('id', '>', $afterId);
                            });
                    });
                }
                $candidates = $query->orderBy('last_dispatch_turn')->orderBy('created_at')
                    ->orderBy('id')->limit(64)->get(['id', 'last_dispatch_turn', 'created_at']);
                foreach ($candidates as $candidate) {
                    $afterTurn = (int) $candidate->last_dispatch_turn;
                    $afterCreatedAt = $candidate->created_at;
                    $afterId = $candidate->id;
                    $claimed = DB::transaction(function () use ($candidate, $limits, $globalBlocked, $blockedActors): ?array {
                        // A shared singleton lock serializes global/user capacity
                        // admission across concurrent Laravel worker processes.
                        $admission = DB::table('operational_settings')->where('id', 1)
                            ->lockForUpdate()->first(['batch_dispatch_turn']);
                        if ($admission === null) {
                            $cause = new \RuntimeException(
                                'Batch worker admission lock is unavailable: operational_settings row 1 is missing. No new remote effect was dispatched.',
                            );
                            $reference = OperationDiagnostics::failure('target-batch-worker', 'batch_admission_unavailable', null, [
                                ...OperationDiagnostics::unexpectedExceptionContext($cause),
                                'source_error_code' => 'operational_settings_row_missing',
                                'gateway_error_message' => $cause->getMessage(),
                                'exception_message_omitted' => false,
                                'batch_id' => $candidate->id,
                                'failure_origin' => 'gateway_admission',
                                'failure_stage' => 'admission',
                                'request_not_sent' => true,
                                'effect_unconfirmed' => false,
                            ]);
                            throw new BatchWorkerFailure($reference, $cause);
                        }
                        $batch = DB::table('target_batches')->where('id', $candidate->id)->lockForUpdate()->first([
                            'id', 'actor_user_id', 'source_channel', 'client_id', 'client_identity_hash',
                            'client_profile_key', 'capability_key',
                            'execution_mode', 'parallelism', 'stop_on_failure', 'cancel_requested_at',
                            'finished_at', 'last_dispatch_turn',
                        ]);
                        if ($batch === null || $batch->finished_at !== null) {
                            return null;
                        }
                        // The ordered page was read before the admission lock.
                        // Another Worker may have claimed this same parent and
                        // moved it behind an independent waiting parent. A fresh
                        // page, not this now-stale snapshot, must decide priority.
                        if ((int) $batch->last_dispatch_turn !== (int) $candidate->last_dispatch_turn) {
                            return ['rescan' => 'contention'];
                        }
                        $now = now();
                        $recoveredCapacity = false;
                        if ($this->journal->expireClaims($batch->id) > 0) {
                            $this->journal->aggregate($batch->id);
                            // Earlier parents may have been skipped because
                            // this later parent's expired claim still occupied
                            // a slot. Only restart after durable retirement
                            // actually opens relevant capacity. Do not count
                            // expired-but-unreconciled claims as free.
                            $actor = (string) $batch->actor_user_id;
                            $recoveredCapacity = ($globalBlocked || isset($blockedActors[$actor]))
                                && $this->activeClaims() < $limits['global_active']
                                && ($globalBlocked || $this->activeClaims($actor) < $limits['user_active']);
                        }
                        if ($batch->cancel_requested_at !== null) {
                            DB::table('target_batch_items')->where('batch_id', $batch->id)
                                ->where('status', 'queued')->update([
                                    'status' => 'canceled', 'finished_at' => $now, 'updated_at' => $now,
                                ]);
                            $this->journal->aggregate($batch->id);

                            return $recoveredCapacity ? ['rescan' => 'recovery'] : null;
                        }
                        if ($batch->stop_on_failure && DB::table('target_batch_items')
                            ->where('batch_id', $batch->id)
                            ->whereIn('status', ['failed', 'blocked', 'outcome_unknown'])->exists()) {
                            DB::table('target_batch_items')->where('batch_id', $batch->id)
                                ->where('status', 'queued')->update([
                                    'status' => 'blocked', 'error_code' => 'stopped_after_failure',
                                    'finished_at' => $now, 'updated_at' => $now,
                                ]);
                            $this->journal->aggregate($batch->id);

                            return $recoveredCapacity ? ['rescan' => 'recovery'] : null;
                        }
                        if ($recoveredCapacity) {
                            return ['rescan' => 'recovery'];
                        }
                        $activeBatch = DB::table('target_batch_items')->where('batch_id', $batch->id)
                            ->whereIn('status', ['dispatching', 'cancel_requested'])->count();
                        if ($activeBatch >= ($batch->execution_mode === 'rolling' ? 1 : (int) $batch->parallelism)) {
                            return null;
                        }
                        if ($this->activeClaims() >= $limits['global_active']) {
                            return ['global_blocked' => true];
                        }
                        if ($this->activeClaims((string) $batch->actor_user_id) >= $limits['user_active']) {
                            return ['actor_blocked' => (string) $batch->actor_user_id];
                        }
                        // Scheduling is parent-local: rolling admits one
                        // child in selected order, concurrent admits up to
                        // its selected parallelism. Another parent's active
                        // Target is not a conflict. Native providers retain
                        // their actual resource/authority/effect fences.
                        $item = DB::table('target_batch_items')
                            ->where('batch_id', $batch->id)
                            ->where('status', 'queued')
                            ->orderBy('position')->lockForUpdate()->first([
                                'id', 'target_record_id', 'target_id_snapshot', 'target_binding_hash',
                            ]);
                        if ($item === null) {
                            $this->journal->aggregate($batch->id);

                            return null;
                        }
                        // The parent is already locked. Busy, canceled and
                        // otherwise ineligible parents never need their large
                        // sealed input. Fetch it only for an actual claim,
                        // using the same current locked-row semantics.
                        $arguments = DB::table('target_batches')->where('id', $batch->id)
                            ->lockForUpdate()->value('arguments_ciphertext');
                        if (! is_string($arguments)) {
                            throw new \RuntimeException('The selected Batch has no sealed arguments.');
                        }
                        $batch->arguments_ciphertext = $arguments;
                        try {
                            $timeout = $this->remoteTimeoutSeconds($batch->capability_key, $arguments);
                            $margin = max(30, (int) config('batch.lease_margin_seconds', 90));
                            $expiry = $timeout <= PHP_INT_MAX - $margin
                                ? DatabaseReservationExpiry::after($now, $timeout + $margin) : null;
                            if ($expiry === null) {
                                throw new BatchReservationException([
                                    'source_error_code' => 'batch_reservation_unrepresentable',
                                    'gateway_error_message' => 'The selected provider duration and worker margin exceed the journal timestamp representation.',
                                ]);
                            }
                        } catch (BatchReservationException $exception) {
                            // This is a known configuration failure for
                            // this child, not an unavailable shared lock.
                            // Settle the queued child without claiming an
                            // attempt, shortening its lease, or blocking
                            // unrelated runnable Batches.
                            $reference = (string) Str::uuid();
                            $diagnostics = OperationDiagnostics::safeContext([
                                ...$exception->diagnostics,
                                'failure_origin' => 'gateway_admission',
                                'failure_stage' => 'admission',
                                'request_not_sent' => true,
                                'effect_unconfirmed' => false,
                                'batch_effect_admitted' => false,
                            ]);
                            DB::table('target_batch_items')->where('id', $item->id)->where('status', 'queued')
                                ->update([
                                    'status' => 'blocked', 'effect_admitted' => false,
                                    'error_code' => 'admission_unavailable',
                                    'diagnostic_reference' => $reference,
                                    'result_ciphertext' => Crypt::encryptString(json_encode([
                                        'ok' => false, 'status' => 'blocked',
                                        'error_code' => 'admission_unavailable',
                                        'diagnostics' => $diagnostics,
                                    ], JSON_THROW_ON_ERROR)),
                                    'finished_at' => $now, 'updated_at' => $now,
                                ]);
                            $this->advanceParentTurn($batch->id, (int) $admission->batch_dispatch_turn, $now);
                            $this->journal->aggregate($batch->id);

                            return [
                                'blocked' => [
                                    'batch_id' => $batch->id, 'target_id' => $item->target_id_snapshot,
                                    'status' => 'blocked', 'error_code' => 'admission_unavailable',
                                    'diagnostic_reference' => $reference,
                                ],
                                'diagnostics' => [...$diagnostics, 'batch_id' => $batch->id, 'batch_child_id' => $item->id],
                            ];
                        }
                        $attemptId = (string) Str::uuid();
                        DB::table('target_batch_items')->where('id', $item->id)->where('status', 'queued')
                            ->update([
                                'status' => 'dispatching', 'dispatch_attempt_id' => $attemptId, 'effect_admitted' => false,
                                'started_at' => $now,
                                'lease_expires_at' => $expiry,
                                'updated_at' => $now,
                            ]);
                        $this->advanceParentTurn($batch->id, (int) $admission->batch_dispatch_turn, $now);

                        return ['batch' => $batch, 'item' => $item, 'attempt' => $attemptId];
                    }, 3);
                    if (isset($claimed['rescan'])) {
                        $stale = true;
                        if ($claimed['rescan'] === 'contention') {
                            $rescan++;
                        }
                        break;
                    }
                    if (($claimed['global_blocked'] ?? false) === true) {
                        $globalBlocked = true;

                        continue;
                    }
                    if (isset($claimed['actor_blocked'])) {
                        $blockedActors[$claimed['actor_blocked']] = true;

                        continue;
                    }
                    if (isset($claimed['blocked'])) {
                        // Journal truth is committed; diagnostics cannot
                        // change it or permit a retry of this child.
                        OperationDiagnostics::failure('target-batch-worker', 'batch_admission_unavailable', null,
                            $claimed['diagnostics'], $claimed['blocked']['diagnostic_reference']);

                        return $claimed['blocked'];
                    }
                    if ($claimed !== null) {
                        try {
                            return $this->perform($claimed['batch'], $claimed['item'], $claimed['attempt']);
                        } catch (BatchWorkerFailure $exception) {
                            throw $exception;
                        } catch (Throwable $exception) {
                            throw $this->halted($claimed['batch'], $claimed['item'], $claimed['attempt'], 'batch_dispatch', $exception);
                        }
                    }
                }
            } while (! $stale && $candidates->count() === 64);
            if (! $stale) {
                break;
            }
        }

        return null;
    }

    /** The existing durable active-state capacity; call under the admission lock. */
    private function activeClaims(?string $actor = null): int
    {
        $query = DB::table('target_batch_items as items')
            ->whereIn('items.status', ['dispatching', 'cancel_requested']);
        if ($actor !== null) {
            $query->join('target_batches as batches', 'batches.id', '=', 'items.batch_id')
                ->where('batches.actor_user_id', $actor);
        }

        return $query->count();
    }

    private function advanceParentTurn(string $batchId, int $currentTurn, Carbon $stamp): void
    {
        // Called inside the existing global and parent lock transaction.
        // A settled pre-claim failure also consumes a scheduling turn, not
        // an active reservation: a large misconfigured Batch cannot starve
        // independent runnable parents.
        $nextTurn = $currentTurn + 1;
        DB::table('operational_settings')->where('id', 1)->update([
            'batch_dispatch_turn' => $nextTurn,
        ]);
        DB::table('target_batches')->where('id', $batchId)->update([
            'status' => 'running', 'last_dispatch_turn' => $nextTurn, 'updated_at' => $stamp,
        ]);
    }

    private function remoteTimeoutSeconds(string $capability, string $encrypted): int
    {
        try {
            $input = json_decode(Crypt::decryptString($encrypted), true, 512, JSON_THROW_ON_ERROR);
            $provider = $this->providers->find($capability);
            if ($provider === null || ! is_array($input) || ! $provider->validArguments($input)) {
                return 30; // Invalid payload is blocked before any new remote effect.
            }

            return max(1, $provider->remoteTimeoutSeconds($input));
        } catch (BatchReservationException $exception) {
            // A diagnosed provider configuration failure is NOT a small
            // substitute lease. Preserve it at the pre-claim boundary.
            throw $exception;
        } catch (Throwable) {
            // No optimistic replay when the sealed input/provider cannot be
            // resolved. The post-claim execution gate will block it safely.
            return 30;
        }
    }

    /** @return array<string,mixed> */
    private function perform(object $batch, object $item, string $attempt): array
    {
        $provider = $this->providers->find((string) $batch->capability_key);
        $user = User::query()->find($batch->actor_user_id);
        $target = Target::query()->find($item->target_record_id);
        $gate = $provider === null ? null : new BatchAttemptAdmission(
            $batch, $item, $attempt, $provider, $this->authority, $this->bindings, $this->access,
        );
        $outcome = ['ok' => false, 'status' => 'blocked', 'error_code' => 'unsupported_connector'];
        if ($gate !== null && $user instanceof User && $target instanceof Target && $gate->allows()) {
            try {
                $arguments = json_decode(Crypt::decryptString($batch->arguments_ciphertext), true, 512, JSON_THROW_ON_ERROR);
                if (is_array($arguments) && $provider->validArguments($arguments)) {
                    $outcome = $provider->execute(
                        $user, $target, $arguments, $gate->allows(...), $batch->source_channel === 'mcp',
                        $gate->admit(...), ActivityAttribution::fromBatch($batch),
                    );
                } else {
                    $outcome = ['ok' => false, 'status' => 'blocked', 'error_code' => 'invalid_stored_arguments'];
                }
            } catch (Throwable $exception) {
                $outcome = ['ok' => false, 'status' => 'outcome_unknown',
                    'error_code' => 'worker_exception_after_claim',
                    'diagnostics' => [...OperationDiagnostics::unexpectedExceptionContext($exception), 'effect_unconfirmed' => true]];
            }
        } elseif ($gate !== null) {
            $outcome['error_code'] = $gate->denial() ?? ($user === null ? 'authorization_revoked' : 'target_changed');
        }
        if ($gate?->denial() !== null
            && in_array($outcome['error_code'] ?? null, ['forbidden', 'authorization_revoked', 'dispatch_lease_expired', 'batch_canceled', 'dispatch_attempt_retired', 'target_changed', 'target_paused', 'target_unavailable'], true)) {
            $outcome['error_code'] = $gate->denial();
            $outcome['diagnostics'] = [
                ...($outcome['diagnostics'] ?? []),
                'failure_origin' => 'gateway_admission', 'failure_stage' => 'admission',
                'source_error_code' => $gate->denial(),
            ];
        }
        $reference = (string) Str::uuid();

        // Commit native result/evidence before any best-effort Activity.
        try {
            $journal = DB::transaction(function () use ($batch, $item, $attempt, $outcome, $reference): array {
                $current = DB::table('target_batches')->where('id', $batch->id)->lockForUpdate()->first(['id']);
                $child = DB::table('target_batch_items')->where('id', $item->id)
                    ->select(['id', 'dispatch_attempt_id', 'status', 'effect_admitted', 'diagnostic_reference'])
                    ->selectRaw('CASE WHEN late_observation_ciphertext IS NULL THEN 0 ELSE 1 END AS late_observation_retained')
                    ->lockForUpdate()->first();
                $same = $current !== null && $child !== null
                    && hash_equals((string) $child->dispatch_attempt_id, $attempt);
                $accepted = $same && in_array($child->status, ['dispatching', 'cancel_requested'], true);
                $neverAdmitted = $same && $child->effect_admitted !== null && ! (bool) $child->effect_admitted;
                $state = in_array($outcome['status'] ?? null, ['completed', 'failed', 'blocked', 'outcome_unknown'], true)
                    ? $outcome['status'] : 'outcome_unknown';
                $error = is_string($outcome['error_code'] ?? null) ? $outcome['error_code'] : null;
                $providerState = $state;
                if ($neverAdmitted && $state === 'completed') {
                    // A provider reporting success without the mandatory marker
                    // is contradictory evidence, not proof of an unsent request.
                    $state = 'outcome_unknown';
                    $error = 'dispatch_evidence_missing';
                    $outcome['diagnostics'] = [...($outcome['diagnostics'] ?? []), 'effect_unconfirmed' => true];
                    $neverAdmitted = false;
                }
                if ($neverAdmitted) {
                    if ($state === 'outcome_unknown' && in_array($error, ['worker_exception_after_claim', 'ssh_execution_unexpected'], true)) {
                        // No new protected effect was admitted by this attempt.
                        // Do not erase provider-native recovery/transport evidence.
                        $state = 'blocked';
                        $outcome['diagnostics']['effect_unconfirmed'] = false;
                    }
                    if ($error === 'batch_canceled') {
                        $state = 'canceled';
                        $error = null;
                    } elseif (in_array($error, ['dispatch_lease_expired', 'dispatch_attempt_retired', 'authorization_revoked', 'target_changed', 'target_paused', 'target_unavailable'], true)) {
                        $state = 'blocked';
                    }
                }
                if ($same && $child->effect_admitted !== null) {
                    $outcome['diagnostics']['batch_effect_admitted'] = (bool) $child->effect_admitted;
                }
                $outcome['status'] = $state;
                $outcome['ok'] = $state === 'completed';
                $outcome['error_code'] = $error;
                if ($accepted) {
                    DB::table('target_batch_items')->where('id', $child->id)->update([
                        'status' => $state, 'error_code' => $error,
                        'result_ciphertext' => Crypt::encryptString(json_encode($outcome, JSON_THROW_ON_ERROR)),
                        'diagnostic_reference' => $reference,
                        'finished_at' => now(), 'updated_at' => now(),
                    ]);
                    $this->journal->aggregate($batch->id);
                } elseif ($same && ! (bool) $child->late_observation_retained) {
                    DB::table('target_batch_items')->where('id', $child->id)->update([
                        'late_observation_ciphertext' => Crypt::encryptString(json_encode([
                            'attempt_id' => $attempt, 'observed_at' => now()->toISOString(),
                            'diagnostic_reference' => $reference, 'observation' => $outcome,
                        ], JSON_THROW_ON_ERROR)),
                        'diagnostic_reference' => $child->diagnostic_reference ?? $reference,
                        'updated_at' => now(),
                    ]);
                }
                $authoritative = DB::table('target_batch_items')->where('id', $item->id)
                    ->first(['status', 'error_code', 'diagnostic_reference']);

                return [
                    'accepted' => $accepted, 'never_admitted' => $neverAdmitted,
                    'provider_status' => $providerState, 'diagnostics' => $outcome['diagnostics'] ?? [],
                    'status' => $authoritative === null ? 'outcome_unknown' : $authoritative->status,
                    'error_code' => $authoritative === null
                        ? 'batch_journal_unavailable' : $authoritative->error_code,
                    'diagnostic_reference' => $authoritative?->diagnostic_reference,
                ];
            }, 3);
        } catch (Throwable $exception) {
            throw $this->halted($batch, $item, $attempt, 'batch_finalize', $exception, $outcome, $reference);
        }

        $accepted = $journal['accepted'];
        $actualState = $journal['status'];
        $actualError = $journal['error_code'];
        $details = [
            'batch_id' => $batch->id,
            'batch_child_id' => $item->id,
            'batch_status' => $actualState,
            'source_channel' => $batch->source_channel,
            'attempt_id' => $attempt,
            'retry_safe' => false,
        ];
        if ($accepted) {
            $details = [...$details, ...$journal['diagnostics']];
            $activityOutcome = $actualState === 'completed' ? 'success'
                : ($actualState === 'outcome_unknown' ? 'unknown' : 'failure');
            $activityOperation = 'target-batch-'.$batch->capability_key;
        } else {
            // The journal has already been reconciled. Retain the separate
            // provider observation without changing the authoritative outcome
            // or authorizing a replay.
            $details = [
                ...$details, ...$journal['diagnostics'], 'failure_stage' => 'batch_reconciliation',
                'late_response_after_lease' => $actualError === 'dispatch_lease_expired',
                'late_provider_status' => $journal['provider_status'],
                'authoritative_status' => $actualState,
                'authoritative_error_code' => $actualError,
                'effect_unconfirmed' => ! $journal['never_admitted'],
            ];
            $activityOutcome = $journal['never_admitted'] ? 'failure' : 'unknown';
            $activityOperation = 'target-batch-late-result';
        }

        // The worker has no HTTP request. Restore the *persisted* originating
        // User/Client identity explicitly, without bearer or refresh tokens.
        // Diagnostics remain best-effort; finalized Journal truth is not.
        try {
            $this->activity->record(
                $reference, $activityOperation, $activityOutcome,
                $target, $accepted ? $actualError : 'late_result_ignored',
                $details, ActivityAttribution::fromBatch($batch),
            );
        } catch (Throwable $exception) {
            // A corrupt provenance witness cannot roll back a remote effect.
            // The durable journal stays authoritative and the worker returns
            // its persisted state, not a fabricated local result.
            OperationDiagnostics::failure(
                'target-batch-attribution', 'batch_diagnostic_unavailable', $target, [
                    'batch_id' => $batch->id, 'batch_child_id' => $item->id,
                    'exception_class' => $exception::class,
                ], $reference,
            );
        }

        return [
            'batch_id' => $batch->id, 'target_id' => $item->target_id_snapshot,
            'status' => $actualState, 'error_code' => $actualError,
            'diagnostic_reference' => $journal['diagnostic_reference'] ?? $reference,
        ];
    }

    /** @param array<string,mixed>|null $observation */
    private function halted(object $batch, object $item, string $attempt, string $stage, Throwable $cause, ?array $observation = null, ?string $reference = null): BatchWorkerFailure
    {
        $reference ??= (string) Str::uuid();
        $details = [
            ...OperationDiagnostics::unexpectedExceptionContext($cause),
            'batch_id' => $batch->id,
            'batch_child_id' => $item->id,
            'attempt_id' => $attempt,
            'failure_origin' => 'gateway_runtime',
            'failure_stage' => $stage,
            'retry_safe' => false,
            'effect_unconfirmed' => true,
        ];
        if ($observation !== null) {
            $details['settlement_unconfirmed'] = true;
            if (in_array($observation['status'] ?? null, ['completed', 'failed', 'blocked'], true)) {
                // Do not relabel a known provider observation as a lost
                // remote response; the durable settlement is uncertain.
                unset($details['effect_unconfirmed']);
            }
            // Preserve the provider observation independently of settlement.
            // Only provider diagnostics and the typed exit code are eligible,
            // never the returned result body or command/output.
            $details['provider_observation'] = [
                ...($observation['diagnostics'] ?? []),
                'batch_status' => $observation['status'] ?? null,
                'provider_error_code' => $observation['error_code'] ?? null,
                'remote_exit_code' => $observation['result']['exit_code'] ?? ($observation['diagnostics']['remote_exit_code'] ?? null),
            ];
        }
        // Same reference as the attempted settlement, including ambiguous
        // commit. Attach only to the exact claim without changing its state
        // or overwriting a reference already retained by reconciliation.
        $details['settlement_reference_attached'] = false;
        try {
            DB::table('target_batch_items')->where('batch_id', $batch->id)
                ->where('id', $item->id)->where('dispatch_attempt_id', $attempt)
                ->whereNull('diagnostic_reference')->update(['diagnostic_reference' => $reference]);
            $details['settlement_reference_attached'] = DB::table('target_batch_items')
                ->where('batch_id', $batch->id)->where('id', $item->id)
                ->where('dispatch_attempt_id', $attempt)->where('diagnostic_reference', $reference)->exists();
        } catch (Throwable) {
            // Operational fallback still identifies the exact attempt.
        }
        // Resolve the exact persisted Target if available, never a reused
        // public slug. A failed DB may prevent both lookup and Activity;
        // the fallback operational log still carries the attempt identity.
        try {
            $target = Target::query()->find($item->target_record_id);
            if (! $target instanceof Target) {
                OperationDiagnostics::failure('target-batch-worker', 'batch_worker_halted', null, [
                    ...$details, 'activity_persisted' => false,
                ], $reference);
            } else {
                $this->activity->record($reference, 'target-batch-worker', 'unknown', $target,
                    'batch_worker_halted', $details, ActivityAttribution::fromBatch($batch));
            }
        } catch (Throwable) {
            OperationDiagnostics::failure('target-batch-worker', 'batch_worker_halted', null, [
                ...$details, 'activity_persisted' => false,
            ], $reference);
        }

        return new BatchWorkerFailure($reference, $cause);
    }
}
