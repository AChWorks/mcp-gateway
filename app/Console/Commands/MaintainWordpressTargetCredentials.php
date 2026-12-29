<?php

namespace App\Console\Commands;

use App\Application\Targets\WpAiBridgeTargetConnectionException;
use App\Application\Targets\WpAiBridgeTargetConnectionService;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetVault;
use App\Infrastructure\OAuth\DownstreamOAuthRefreshIdentity;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Throwable;

final class MaintainWordpressTargetCredentials extends Command
{
    protected $signature = 'gateway:wordpress-credentials-maintain {--limit=50}';

    protected $description = 'Renew due WordPress Target credentials before idle refresh-token expiry.';

    public function handle(WpAiBridgeTargetConnectionService $connections): int
    {
        $option = $this->option('limit');
        if (! is_string($option) || preg_match('/^[1-9][0-9]{0,2}$/D', $option) !== 1
            || (int) $option > 200) {
            $this->error('The limit must be an integer from 1 to 200.');

            return self::FAILURE;
        }

        // A durable keyset lets each scheduler run advance even if hundreds of
        // old Targets stay due because their credentials/endpoint are unusable.
        // Intent-bearing credentials are never replayed by this cursor.
        $cursor = DB::table('wp_credential_maintenance_progress')->where('id', 1)->first();
        if ($cursor === null) {
            throw new \RuntimeException('WordPress credential maintenance migration is missing.');
        }
        $query = static function (?object $after) use ($option) {
            return DB::table('downstream_oauth_credential_metadata as metadata')
                ->join('target_credentials as credentials', 'metadata.credential_id', '=', 'credentials.id')
                ->join('targets', 'credentials.target_record_id', '=', 'targets.id')
                ->where('targets.connector_type', 'wp_ai_bridge')
                ->where('targets.connection_state', TargetConnectionState::Connected->value)
                ->whereNull('credentials.owner_user_id')->where('credentials.owner_slot', 0)
                ->where('credentials.connector_type', 'wp_ai_bridge')
                ->where('credentials.purpose', WpAiBridgeTargetVault::PURPOSE)
                ->whereNotNull('metadata.refresh_due_at')
                ->where('metadata.refresh_due_at', '<=', now())
                ->whereNotExists(static function ($q): void {
                    $q->selectRaw('1')->from('downstream_oauth_refresh_intents as intents')
                        ->whereColumn('intents.target_record_id', 'targets.id')
                        ->whereNull('intents.owner_user_id')->where('intents.owner_slot', 0);
                })
                ->when($after !== null && $after->last_due_at !== null && $after->last_target_id !== null,
                    static fn ($q) => $q->where(static function ($position) use ($after): void {
                        $position->where('metadata.refresh_due_at', '>', $after->last_due_at)
                            ->orWhere(static function ($same) use ($after): void {
                                $same->where('metadata.refresh_due_at', $after->last_due_at)
                                    ->where('targets.id', '>', $after->last_target_id);
                            });
                    }))
                ->orderBy('metadata.refresh_due_at')->orderBy('targets.id')
                ->limit((int) $option)->get(['targets.id', 'metadata.refresh_due_at']);
        };
        $due = $query($cursor);
        if ($due->isEmpty() && $cursor->last_target_id !== null) {
            DB::table('wp_credential_maintenance_progress')->where('id', 1)->update([
                'last_due_at' => null, 'last_target_id' => null, 'updated_at' => now(),
            ]);
            $due = $query(null);
        }

        // Dispose only pre-admission reservations after selecting normal work.
        // The atomic predicate competes with the pre-wire admission update.
        // A missing reservation makes that update fail before any transmission.
        DB::table('downstream_oauth_refresh_intents')
            ->whereNull('owner_user_id')->where('owner_slot', 0)
            ->where('wp_operation_id', '')->where('attempts', 1)
            ->where('created_at', '<=', now()->subSeconds(90))->delete();

        $success = 0;
        $failures = 0;
        $recovered = 0;
        // Independent of the idle cursor: settle even after an interrupted worker.
        // Old, generic and owner-scoped grants never enter this path.
        $pending = DB::table('downstream_oauth_refresh_intents as i')
            ->join('targets as t', 't.id', '=', 'i.target_record_id')
            ->where('t.connector_type', 'wp_ai_bridge')->where('t.operations_paused', false)
            ->whereNull('i.owner_user_id')->where('i.owner_slot', 0)
            ->whereNotNull('i.wp_operation_id')
            ->where('i.created_at', '>', now()->subSeconds(WpAiBridgeTargetConnectionService::RECOVERY_WINDOW))
            ->orderBy('i.wp_checked_at')->orderBy('i.updated_at')->orderBy('i.id')->select('i.*')->cursor()
            ->filter(static fn (object $row): bool => WpAiBridgeTargetConnectionService::delayedRetryDue($row))
            ->take((int) $option)->collect();
        $due = $due->take((int) $option - $pending->count());
        foreach ($pending as $intent) {
            // Rotate even when a changed binding prevents claiming this row.
            // Never use the actual dispatch timestamp as a scan cursor.
            DB::table('downstream_oauth_refresh_intents')->where('id', $intent->id)
                ->update(['wp_checked_at' => now()]);
            $target = Target::query()->find($intent->target_record_id);
            if (! $target instanceof Target) {
                continue;
            }
            try {
                $connections->recoverDelayed($target, (string) $intent->id);
                $success++;
                $recovered++;
            } catch (Throwable $exception) {
                $failures++;
                Log::warning('WordPress delayed refresh recovery declined.', [
                    'target_id' => $target->target_id,
                    'reason' => $exception instanceof WpAiBridgeTargetConnectionException ? $exception->reason : 'local_failure',
                ]);
            }
        }

        $last = null;
        foreach ($due as $selected) {
            $last = $selected;
            $id = (string) $selected->id;
            $target = Target::query()->find((string) $id);
            if (! $target instanceof Target) {
                continue;
            }

            try {
                $connections->routingContext($target, renewIfDue: true);
                $success++;
            } catch (WpAiBridgeTargetConnectionException $exception) {
                if ($exception->reason === 'refresh_ambiguous' && $exception->refreshIdentity !== null) {
                    // Settle this exact newly ambiguous refresh before another
                    // potentially blocking Target request can consume its
                    // original recovery window. The service owns the bounded
                    // wait, exact identity, current authority and replay fence.
                    if ($this->recoverFreshRefresh($connections, $exception->refreshIdentity, (string) $target->target_id)) {
                        $success++;
                        $recovered++;
                    } else {
                        $failures++;
                    }

                    continue;
                }
                $failures++;
                Log::warning('WordPress Target credential maintenance declined.', [
                    'target_id' => $target->target_id,
                    'reason' => $exception->reason,
                ]);
            } catch (Throwable) {
                $failures++;
                Log::warning('WordPress Target credential maintenance encountered a local error.', [
                    'target_id' => $target->target_id,
                ]);
            }
        }

        if ($last !== null) {
            DB::table('wp_credential_maintenance_progress')->where('id', 1)->update([
                'last_due_at' => $last->refresh_due_at,
                'last_target_id' => $last->id,
                'updated_at' => now(),
            ]);
        }
        $this->info(sprintf('WordPress Target maintenance: scanned=%d renewed=%d recovered=%d failed=%d',
            $due->count() + $pending->count(), $success, $recovered, $failures));

        return $failures === 0 ? self::SUCCESS : self::FAILURE;
    }

    /**
     * Settle only an exact ambiguous exchange initiated by this invocation.
     * Never launch ordinary refresh work or replay beyond the original window.
     */
    private function recoverFreshRefresh(
        WpAiBridgeTargetConnectionService $connections,
        DownstreamOAuthRefreshIdentity $identity,
        string $targetId,
    ): bool {
        try {
            $target = Target::query()->find($identity->targetId);
            if (! $target instanceof Target) {
                throw new WpAiBridgeTargetConnectionException(
                    'target_not_found', 'The WordPress Target is no longer available.');
            }
            $connections->recoverAmbiguousRefresh($target, $identity);

            return true;
        } catch (WpAiBridgeTargetConnectionException $exception) {
            Log::warning('WordPress Target automatic refresh recovery declined.', [
                'target_id' => $targetId,
                'reason' => $exception->reason,
            ]);
        } catch (Throwable) {
            Log::warning('WordPress Target automatic refresh recovery failed locally.', [
                'target_id' => $targetId,
            ]);
        }

        return false;
    }
}
