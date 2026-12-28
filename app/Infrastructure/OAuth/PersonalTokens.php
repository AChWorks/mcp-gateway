<?php

namespace App\Infrastructure\OAuth;

use App\Infrastructure\Activity\ActivityAttribution;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\OAuth\League\Entities\ClientEntity;
use App\Infrastructure\OAuth\League\Entities\ScopeEntity;
use App\Infrastructure\OAuth\League\Repositories\AccessTokenRepository;
use App\Support\CorrelationId;
use DateTimeImmutable;
use Illuminate\Database\Query\Builder;
use Illuminate\Support\Collection;
use Illuminate\Support\Facades\DB;
use League\OAuth2\Server\CryptKey;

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

        return $this->owned($userId)->where('expires_at', '>', now())
            ->whereIn('authorization_id', DB::table('oauth_authorizations')->select('id')
                ->where('client_profile_key', 'personal')->where('client_profile_generation', $generation)
                ->whereNull('revoked_at'))
            ->orderByDesc('created_at')->get(['id', 'personal_label', 'expires_at']);
    }

    /** @return array{bearer:string,reference:string} */
    public function issue(int $userId, string $label, DateTimeImmutable $expires): array
    {
        return DB::transaction(function () use ($userId, $label, $expires): array {
            $scope = (string) config('oauth.scope');
            $this->grants->approve($userId, 'personal', (string) config('oauth.resource'), [$scope]);
            $token = $this->tokens->getNewToken(new ClientEntity('personal', 'Personal MCP tokens', []), [new ScopeEntity($scope)], (string) $userId);
            $token->setIdentifier(bin2hex(random_bytes(40)));
            $token->setExpiryDateTime($expires);
            $token->setPrivateKey(new CryptKey((string) config('oauth.keys.private')));
            $this->tokens->persistNewAccessToken($token);
            DB::table('oauth_access_tokens')->where('id', $token->getIdentifier())->update(['personal_label' => $label]);
            $this->record($userId, 'personal-token-created');

            return ['bearer' => $token->toString(), 'reference' => substr($token->getIdentifier(), 0, 12)];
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
