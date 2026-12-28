<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Activity\ActivityAttribution;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\OAuth\League\Repositories\AccessTokenRepository;
use App\Support\CorrelationId;
use Carbon\CarbonImmutable;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;

final readonly class PersonalTokens
{
    public function __construct(
        private OAuthAuthorizationStore $grants,
        private AccessTokenRepository $tokens,
        private ActivityRecorder $activity,
    ) {}

    private function owned(int $userId): Builder
    {
        return DB::table('oauth_access_tokens')->where('client_id', 'personal')
            ->where('user_id', $userId)->whereNotNull('personal_label')->whereNull('revoked_at');
    }

    /** @return Collection<int,\stdClass> */
    public function current(int $userId, ?int $generation): Collection
    {
        if ($generation === null) {
            return new Collection;
        }

        return $this->owned($userId)->where(fn (Builder $q) => $q->whereNull('expires_at')->orWhere('expires_at', '>', now()))
            ->whereIn('authorization_id', DB::table('oauth_authorizations')->select('id')
                ->where('client_profile_key', 'personal')->where('client_profile_generation', $generation)
                ->whereNull('revoked_at'))
            ->orderByDesc('created_at')->get(['id', 'personal_label', 'expires_at']);
    }

    /** @return array{bearer:string,reference:string,expiresAt:?string} */
    public function issue(int $userId, string $label, PersonalTokenLifetime $lifetime): array
    {
        return DB::transaction(function () use ($userId, $label, $lifetime): array {
            $scope = (string) config('oauth.scope');
            $this->grants->approve($userId, 'personal', (string) config('oauth.resource'), [$scope]);
            $bearer = 'mcp_'.rtrim(strtr(base64_encode(random_bytes(32)), '+/', '-_'), '=');
            $id = hash('sha256', $bearer);
            $start = CarbonImmutable::now('UTC');
            $expires = $lifetime->expiry($start);
            $this->tokens->persistPersonal($id, $userId, $scope, $label, $expires);

            $this->record($userId, 'personal-token-created');

            return ['bearer' => $bearer, 'reference' => substr($id, 0, 12), 'expiresAt' => $expires?->format('Y-m-d H:i:s T')];
        });
    }

    public function revoke(int $userId, string $id): void
    {
        DB::transaction(function () use ($userId, $id): void {
            abort_unless($this->owned($userId)->where('id', $id)->update(['revoked_at' => now(), 'updated_at' => now()]) === 1, 404);
            $this->record($userId, 'personal-token-revoked');
        });
    }

    private function record(int $userId, string $operation): void
    {
        $this->activity->recordRequired(CorrelationId::current(), $operation, 'success', attribution: ActivityAttribution::humanClientControl($userId, 'personal', 'personal'));
    }
}
