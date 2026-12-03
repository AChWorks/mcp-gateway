<?php

namespace App\Application\Batch;

use App\Models\User;
use Illuminate\Database\QueryException;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use Throwable;

/**
 * Connector-neutral, bounded-memory durable Batch journal and admission.
 * No network effect occurs inside a DB transaction; a committed dispatch
 * claim is NEVER automatically requeued after an uncertain worker crash.
 */
final readonly class TargetBatchCoordinator
{
    private const SUMMARY_COLUMNS = [
        'id', 'capability_key', 'status', 'execution_mode', 'parallelism',
        'target_count', 'cancel_requested_at', 'created_at', 'finished_at',
    ];

    public function __construct(
        private TargetBatchPlanner $planner,
        private DeferredBatchAuthority $authority,
        private TargetBatchJournal $journal,
    ) {}

    /**
     * @param  array<string,mixed>  $origin  Produced only by DeferredBatchAuthority
     * @param  list<string>  $targetIds
     * @param  array<string,mixed>  $arguments
     * @return array<string,mixed>
     */
    public function preview(
        User $user, array $origin, string $capability, array $targetIds,
        array $arguments, string $mode = 'concurrent', bool $stopOnFailure = false,
        int $parallelism = 1,
    ): array {
        return $this->planner->preview(
            $user, $origin, $capability, $targetIds, $arguments, $mode, $stopOnFailure, $parallelism,
        );
    }

    /**
     * @param  array<string,mixed>  $origin
     * @param  list<string>  $targetIds
     * @param  array<string,mixed>  $arguments
     * @return array<string,mixed>
     */
    public function create(
        User $user, array $origin, string $requestId, string $capability,
        array $targetIds, array $arguments, string $previewToken,
        string $mode = 'concurrent', bool $stopOnFailure = false, int $parallelism = 1,
    ): array {
        if (! Str::isUuid($requestId)) {
            throw new BatchRequestRejection('invalid_request_id', 'request_id must be a stable UUID.');
        }
        // First recover the *original* immutable request. A lost response
        // remains recoverable after Preview expiry, ACL or Target drift.
        // This lookup never authorizes a new remote dispatch.
        $intent = $this->planner->requestIntent(
            $user, $origin, $capability, $targetIds, $arguments, $mode, $stopOnFailure, $parallelism,
        );
        $existing = $this->existingRequest($user, $origin, $requestId);
        if ($existing !== null) {
            return $this->recoverExisting($existing, $user, $origin, $intent);
        }

        // Only a *new* Batch needs current Target eligibility and exact
        // time-bound Preview authorization. Never re-admit a duplicate.
        $preview = $this->preview(
            $user, $origin, $capability, $targetIds, $arguments, $mode, $stopOnFailure, $parallelism,
        );
        if (! $this->planner->tokenValid($previewToken, $preview['fingerprint'])) {
            throw new BatchRequestRejection('preview_invalid_or_stale', 'Batch preview expired or exact Target, binding, operation or arguments changed. Preview again.');
        }
        if ($preview['eligible_count'] === 0) {
            throw new BatchRequestRejection('no_eligible_targets', 'No currently authorized, connected Target supports this operation.');
        }

        $id = (string) Str::ulid();
        $now = now();
        try {
            DB::transaction(static function () use (
                $user, $origin, $requestId, $capability, $arguments, $preview, $intent,
                $mode, $stopOnFailure, $parallelism, $id, $now,
            ): void {
                DB::table('target_batches')->insert([
                    'id' => $id, 'actor_user_id' => $user->getKey(),
                    'source_channel' => $origin['source_channel'],
                    'client_id' => $origin['client_id'],
                    'client_identity_hash' => $origin['client_identity_hash'],
                    'client_profile_key' => $origin['client_profile_key'],
                    'client_profile_generation' => $origin['client_profile_generation'],
                    'authorization_id' => $origin['authorization_id'],
                    'resource_hash' => $origin['resource_hash'],
                    'request_id' => $requestId,
                    'request_fingerprint' => $preview['fingerprint'],
                    'request_intent_hash' => $intent,
                    'capability_key' => $capability,
                    'arguments_ciphertext' => Crypt::encryptString(json_encode($arguments, JSON_THROW_ON_ERROR)),
                    'execution_mode' => $mode, 'stop_on_failure' => $stopOnFailure,
                    'parallelism' => $parallelism, 'target_count' => $preview['selected_count'],
                    'status' => 'queued', 'created_at' => $now, 'updated_at' => $now,
                ]);
                // Chunk inserts to avoid SQL parameter and packet limits when
                // selecting hundreds or thousands of recorded Targets.
                $rows = [];
                foreach ($preview['items'] as $position => $item) {
                    $rows[] = [
                        'id' => (string) Str::ulid(), 'batch_id' => $id,
                        'target_record_id' => $item['target_record_id'],
                        'target_id_snapshot' => $item['target_id'],
                        'connector_type_snapshot' => $item['connector_type'] ?? 'unknown',
                        'target_binding_hash' => $item['binding_hash'],
                        'position' => $position, 'status' => $item['status'],
                        'error_code' => $item['error_code'],
                        'created_at' => $now, 'updated_at' => $now,
                        ...($item['status'] === 'blocked' ? ['finished_at' => $now] : []),
                    ];
                    if (count($rows) >= 100) {
                        DB::table('target_batch_items')->insert($rows);
                        $rows = [];
                    }
                }
                if ($rows !== []) {
                    DB::table('target_batch_items')->insert($rows);
                }
            }, 3);
        } catch (QueryException $exception) {
            // An exact concurrent retry may have won the unique request key.
            $existing = $this->existingRequest($user, $origin, $requestId);
            if ($existing === null) {
                throw $exception;
            }

            return $this->recoverExisting($existing, $user, $origin, $intent);
        }

        return $this->summary(DB::table('target_batches')->where('id', $id)->firstOrFail(self::SUMMARY_COLUMNS));
    }

    /** @param array<string,mixed> $origin
     * @return array<string,mixed>
     */
    public function status(User $user, array $origin, string $id, int $offset = 0, int $limit = 50, string $view = 'full'): array
    {
        $batch = $this->owned($user, $origin, $id);
        if ($offset < 0 || $limit < 1 || $limit > 100 || ! in_array($view, ['summary', 'items', 'full'], true)) {
            throw new BatchRequestRejection('invalid_result_window', 'Invalid Batch result window or view.');
        }
        if ($view === 'summary') {
            return [...$this->summary($batch), 'view' => 'summary'];
        }

        $query = DB::table('target_batch_items')->where('batch_id', $batch->id)
            ->select(['target_id_snapshot', 'status', 'error_code', 'started_at', 'finished_at', 'diagnostic_reference'])
            ->orderBy('position')->offset($offset)->limit($limit);
        if ($view === 'items') {
            // Presence is not proof that ciphertext can still be decoded.
            // No retained result body crosses the DB/PHP boundary in this view.
            $query->selectRaw("CASE WHEN result_ciphertext IS NULL OR result_ciphertext = '' THEN 0 ELSE 1 END AS result_retained");
        } else {
            $query->addSelect('result_ciphertext');
        }

        $items = [];
        foreach ($query->get() as $item) {
            $metadata = [
                'target_id' => $item->target_id_snapshot,
                'status' => $item->status, 'error_code' => $item->error_code,
                'started_at' => $item->started_at, 'finished_at' => $item->finished_at,
                'diagnostic_reference' => $item->diagnostic_reference,
            ];
            if ($view === 'items') {
                $items[] = [...$metadata, 'result_state' => (bool) $item->result_retained ? 'retained_unchecked' : 'not_retained'];

                continue;
            }

            $result = null;
            if (is_string($item->result_ciphertext) && $item->result_ciphertext !== '') {
                try {
                    $result = json_decode(Crypt::decryptString($item->result_ciphertext), true, 512, JSON_THROW_ON_ERROR);
                } catch (Throwable) {
                    $result = ['unavailable' => 'Encrypted result could not be decoded; do not assume success.'];
                }
            }
            $items[] = [...$metadata, 'result' => $result];
        }

        return [...$this->summary($batch), ...($view === 'items' ? ['view' => 'items'] : []), 'items' => $items,
            'offset' => $offset, 'next_offset' => $offset + count($items) < (int) $batch->target_count
                ? $offset + count($items) : null];
    }

    /** @param array<string,mixed> $origin
     * @return array<string,mixed>
     */
    public function cancel(User $user, array $origin, string $id): array
    {
        $batch = $this->owned($user, $origin, $id);
        DB::transaction(function () use ($batch): void {
            $current = DB::table('target_batches')->where('id', $batch->id)->lockForUpdate()->first(['id', 'finished_at']);
            if ($current === null || $current->finished_at !== null) {
                return;
            }
            $now = now();
            DB::table('target_batches')->where('id', $batch->id)->update([
                'cancel_requested_at' => $now, 'status' => 'cancel_requested', 'updated_at' => $now,
            ]);
            // Queued or explicitly never-admitted claims can be retired.
            // Other in-flight claims only receive a cancellation request;
            // this is not remote process termination.
            DB::table('target_batch_items')->where('batch_id', $batch->id)->where('status', 'queued')
                ->update(['status' => 'canceled', 'finished_at' => $now, 'updated_at' => $now]);
            DB::table('target_batch_items')->where('batch_id', $batch->id)->where('status', 'dispatching')
                ->where('effect_admitted', false)
                ->update(['status' => 'canceled', 'finished_at' => $now, 'updated_at' => $now]);
            DB::table('target_batch_items')->where('batch_id', $batch->id)->where('status', 'dispatching')
                ->update(['status' => 'cancel_requested', 'updated_at' => $now]);
            $this->journal->aggregate($current->id);
        }, 3);

        return $this->summary(DB::table('target_batches')->where('id', $id)->firstOrFail(self::SUMMARY_COLUMNS));
    }

    /** @param array<string,mixed> $origin
     * @return array<string,mixed>
     */
    public function list(User $user, array $origin, ?string $cursor = null, int $limit = 20): array
    {
        if ($limit < 1 || $limit > 100 || ($cursor !== null && ! Str::isUlid($cursor))) {
            throw new BatchRequestRejection('invalid_history_window', 'Invalid Batch history cursor or page size.');
        }
        $query = DB::table('target_batches')
            ->where('actor_user_id', $user->getKey())
            ->where('source_channel', $origin['source_channel'])
            ->where('client_identity_hash', $origin['client_identity_hash'])
            ->orderByDesc('id');
        if ($cursor !== null) {
            $query->where('id', '<', $cursor);
        }
        $rows = $query->limit($limit + 1)->get(self::SUMMARY_COLUMNS);
        $hasMore = $rows->count() > $limit;
        $page = $rows->take($limit);
        // Aggregate only the actor/client-scoped visible page, not the
        // look-ahead row or retained payloads. Avoid one query per Batch.
        $counts = $this->countsFor($page->pluck('id')->all());
        $items = $page->map(fn ($row): array => $this->summary($row, $counts[$row->id] ?? []))->all();

        return ['ok' => true, 'batches' => $items,
            'next_cursor' => $hasMore ? $rows->get($limit - 1)->id : null];
    }

    /** @param array<string,mixed> $origin */
    private function existingRequest(User $user, array $origin, string $requestId): ?object
    {
        return DB::table('target_batches')
            ->where('actor_user_id', $user->getKey())
            ->where('source_channel', $origin['source_channel'])
            ->where('client_identity_hash', $origin['client_identity_hash'])
            ->where('request_id', $requestId)->first([...self::SUMMARY_COLUMNS, 'request_intent_hash']);
    }

    /** @param array<string,mixed> $origin
     * @return array<string,mixed>
     */
    private function recoverExisting(object $batch, User $user, array $origin, string $intent): array
    {
        if (! hash_equals((string) $batch->request_intent_hash, $intent)) {
            throw new BatchRequestRejection('request_intent_mismatch', 'request_id is already bound to different original Batch input.');
        }

        // Existing-request recovery is READ-only. The entrypoint has already
        // captured the *current* authenticated Web session or MCP token and
        // Client. Validate that current origin rather than the original
        // persisted consent, which may legitimately be revoked or replaced.
        // The original consent/generation remain saved in the Batch and are
        // still required by TargetBatchWorker before any new remote effect.
        $currentUser = User::query()->find($user->getKey());
        if (! $currentUser instanceof User || ! $this->authority->allows(
            (object) [...$origin, 'actor_user_id' => (int) $user->getKey()], $currentUser,
        )) {
            throw new BatchRequestRejection('batch_unavailable', 'Original Batch is not readable under current User/Client authorization.');
        }

        return $this->summary($batch);
    }

    /** @param list<string> $ids
     * @return array<string,array<string,int>>
     */
    private function countsFor(array $ids): array
    {
        if ($ids === []) {
            return [];
        }
        $counts = [];
        foreach (DB::table('target_batch_items')->whereIn('batch_id', $ids)
            ->selectRaw('batch_id, status, count(*) as total')->groupBy('batch_id', 'status')->get() as $row) {
            $counts[$row->batch_id][$row->status] = (int) $row->total;
        }

        return $counts;
    }

    /** @param array<string,int>|null $counts
     * @return array<string,mixed>
     */
    private function summary(object $batch, ?array $counts = null): array
    {
        $counts ??= $this->countsFor([$batch->id])[$batch->id] ?? [];

        return [
            'ok' => true, 'batch_id' => $batch->id, 'capability' => $batch->capability_key,
            'status' => $batch->status, 'execution_mode' => $batch->execution_mode,
            'parallelism' => (int) $batch->parallelism,
            'target_count' => (int) $batch->target_count, 'counts' => $counts,
            'cancel_requested' => $batch->cancel_requested_at !== null,
            'created_at' => $batch->created_at, 'finished_at' => $batch->finished_at,
        ];
    }

    /** @param array<string,mixed> $origin */
    private function owned(User $user, array $origin, string $id): object
    {
        if (! Str::isUlid($id)) {
            throw new BatchRequestRejection('batch_unavailable', 'Batch not found or not authorized.');
        }
        $batch = DB::table('target_batches')->where('id', $id)
            ->where('actor_user_id', $user->getKey())
            ->where('source_channel', $origin['source_channel'])
            ->where('client_identity_hash', $origin['client_identity_hash'])->first(self::SUMMARY_COLUMNS);
        if ($batch === null) {
            throw new BatchRequestRejection('batch_unavailable', 'Batch not found or not authorized.');
        }

        return $batch;
    }
}
