<?php

namespace App\Application\Targets;

use App\Domain\Targets\Target;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Infrastructure\OAuth\DownstreamOAuthStore;
use App\Models\User;
use Closure;
use Illuminate\Support\Facades\DB;

/** One issuer/session/account-bound callback route for personal downstream grants. */
final class PersonalOAuthCallback
{
    public function ownsOAuthState(string $type, string $stateHash): bool
    {
        return DB::table(DownstreamOAuthStore::FLOWS)
            ->join('targets', 'targets.id', '=', DownstreamOAuthStore::FLOWS.'.target_record_id')
            ->where('state_hash', $stateHash)->where('targets.connector_type', $type)
            ->whereNotNull(DownstreamOAuthStore::FLOWS.'.owner_user_id')->exists();
    }

    public function completeOAuthCallback(string $type, Closure $bindingFor, string $state, ?string $code, ?string $issuer, ?string $error): TargetOAuthCallbackResult
    {
        $actor = request()->user();
        $key = request()->route('issuerKey');
        if (! $actor instanceof User || ! is_string($key)) {
            throw new TargetConnectorFailure(__('The OAuth callback must match the initiating Gateway account and callback.'), reason: 'invalid_state');
        }
        $flow = DB::table(DownstreamOAuthStore::FLOWS)
            ->join('targets', 'targets.id', '=', DownstreamOAuthStore::FLOWS.'.target_record_id')
            ->where('state_hash', hash('sha256', $state))
            ->where('targets.connector_type', $type)->where(DownstreamOAuthStore::FLOWS.'.owner_user_id', $actor->getKey())
            ->first([DownstreamOAuthStore::FLOWS.'.target_record_id']);
        $target = $flow === null ? null : Target::query()->find($flow->target_record_id);
        if ($target === null || DownstreamOAuthProfile::forTarget($target)?->callback_key !== $key) {
            throw new TargetConnectorFailure(__('The OAuth callback does not match the initiating account or issuer.'), reason: 'invalid_state');
        }

        $claim = new class
        {
            public bool $claimed = false;
        };
        try {
            $binding = $bindingFor($target, $actor);
            app(DownstreamOAuthLifecycle::class)->complete($binding, $state, request()->session()->getId(),
                DownstreamOAuthClientDocument::redirectUri($key), $code, $issuer, $error,
                static function () use ($claim): void {
                    $claim->claimed = true;
                });
        } catch (OutboundRequestException|UnsafeOutboundTarget $exception) {
            if ($claim->claimed) {
                return new TargetOAuthCallbackResult($target,
                    __('Account authorization did not complete. Check your current connection status.'),
                    'admin.targets.oauth-account', $exception->reason);
            }
            throw new TargetConnectorFailure(__('Account authorization did not complete. Open Your connection and check the current status.'), reason: $exception->reason);
        }

        return new TargetOAuthCallbackResult($target, __('Your account was connected.'), 'admin.targets.oauth-account');
    }
}
