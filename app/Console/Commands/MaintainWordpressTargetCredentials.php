<?php

namespace App\Console\Commands;

use App\Application\Targets\WpAiBridgeTargetConnectionException;
use App\Application\Targets\WpAiBridgeTargetConnectionService;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetVault;
use App\Infrastructure\OAuth\DownstreamOAuthRefreshIdentity;
use App\Infrastructure\OAuth\DownstreamOAuthStore;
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

        $success = 0;
        $failures = 0;
        $recovered = 0;
        /** @var list<array{identity:DownstreamOAuthRefreshIdentity,target_id:string}> $recoveries */
        $recoveries = [];
        $last = null;
        foreach ($due as $selected) {
            $last = $selected;
            $id = (string) $selected->id;
            // Drain an older recovery before its 45-second Gateway window
            // closes; waiting happens only once for the tail of the batch.
            $this->recoverPending($recoveries, $connections, $success, $failures, $recovered, false);
            $target = Target::query()->find((string) $id);
            if (! $target instanceof Target) {
                continue;
            }

            try {
                $connections->routingContext($target, renewIfDue: true);
                $success++;
            } catch (WpAiBridgeTargetConnectionException $exception) {
                if ($exception->reason === 'refresh_ambiguous' && $exception->refreshIdentity !== null) {
                    // A first rotating-token response can be lost. Bridge
                    // supports ONE same-client/Target old-token recovery for
                    // 60 seconds; the underlying service fences attempts and
                    // revocation. A minute-based cron cannot wait for a new
                    // tick and still reliably meet that deadline.
                    $recoveries[] = [
                        'identity' => $exception->refreshIdentity,
                        'target_id' => (string) $target->target_id,
                    ];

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

        $this->recoverPending($recoveries, $connections, $success, $failures, $recovered, true);
        if ($last !== null) {
            DB::table('wp_credential_maintenance_progress')->where('id', 1)->update([
                'last_due_at' => $last->refresh_due_at,
                'last_target_id' => $last->id,
                'updated_at' => now(),
            ]);
        }
        $this->info(sprintf('WordPress Target maintenance: scanned=%d renewed=%d recovered=%d failed=%d',
            $due->count(), $success, $recovered, $failures));

        return $failures === 0 ? self::SUCCESS : self::FAILURE;
    }

    /**
     * Finish only fresh ambiguous exchanges initiated in THIS maintenance
     * invocation. No workers, retrying stale/terminal refresh, or replay
     * past the single-use WordPress recovery window.
     *
     * @param  list<array{identity:DownstreamOAuthRefreshIdentity,target_id:string}>  $pending
     */
    private function recoverPending(
        array &$pending,
        WpAiBridgeTargetConnectionService $connections,
        int &$success,
        int &$failures,
        int &$recovered,
        bool $waitForReady,
    ): void {
        while ($pending !== []) {
            $current = $pending[0];
            $identity = $current['identity'];
            $intent = DownstreamOAuthStore::targetRefreshIntents()
                ->where('target_record_id', $identity->targetId)->first();
            // Scheduling is only an optimization. The service rechecks this
            // exact identity under lock and never creates new refresh work.
            if ($intent !== null && $identity->matchesIntent($intent) && ! $waitForReady) {
                $createdAt = strtotime((string) $intent->created_at);
                $age = $createdAt === false ? 45 : time() - $createdAt;
                $minimumAge = $connections->refreshRecoveryMinimumAge($intent);
                if ((int) $intent->attempts === 1 && $age >= 0 && $age < $minimumAge && $minimumAge < 45) {
                    return;
                }
            }

            $target = Target::query()->find($identity->targetId);
            try {
                if (! $target instanceof Target) {
                    throw new WpAiBridgeTargetConnectionException(
                        'target_not_found', 'The WordPress Target is no longer available.');
                }
                $connections->recoverAmbiguousRefresh($target, $identity);
                $success++;
                $recovered++;
            } catch (WpAiBridgeTargetConnectionException $exception) {
                $failures++;
                Log::warning('WordPress Target automatic refresh recovery declined.', [
                    'target_id' => $current['target_id'],
                    'reason' => $exception->reason,
                ]);
            } catch (Throwable) {
                $failures++;
                Log::warning('WordPress Target automatic refresh recovery failed locally.', [
                    'target_id' => $current['target_id'],
                ]);
            }
            array_shift($pending);
        }
    }
}
