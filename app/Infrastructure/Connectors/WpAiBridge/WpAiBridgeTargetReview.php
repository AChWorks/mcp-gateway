<?php

namespace App\Infrastructure\Connectors\WpAiBridge;

use App\Domain\Targets\Target;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;

/** Read only the same persisted blockers used by WordPress recovery. */
final readonly class WpAiBridgeTargetReview
{
    /** @param Builder<Target> $query */
    public function constrain(Builder $query): void
    {
        $query->where(function (Builder $pending): void {
            $pending->whereExists(function (QueryBuilder $intent): void {
                $intent->selectRaw('1')->from('downstream_oauth_refresh_intents')
                    ->whereColumn('downstream_oauth_refresh_intents.target_record_id', 'targets.id')
                    ->whereNull('downstream_oauth_refresh_intents.owner_user_id')->where('downstream_oauth_refresh_intents.owner_slot', 0);
            })->orWhereExists(function (QueryBuilder $intent): void {
                $intent->selectRaw('1')->from('downstream_oauth_revocation_intents')
                    ->whereColumn('downstream_oauth_revocation_intents.target_record_id', 'targets.id')
                    ->whereNull('downstream_oauth_revocation_intents.owner_user_id')->where('downstream_oauth_revocation_intents.owner_slot', 0);
            });
        });
    }
}
