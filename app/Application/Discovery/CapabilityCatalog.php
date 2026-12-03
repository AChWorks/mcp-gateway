<?php

namespace App\Application\Discovery;

use App\Application\Access\AccessControl;
use App\Domain\Targets\Target;
use App\Models\User;
use Illuminate\Contracts\Container\Container;
use Illuminate\Database\Eloquent\Builder;

/** Connector-local participation; never registers a dynamic execution tool. */
final readonly class CapabilityCatalog
{
    /** @var list<class-string<CapabilityProvider>> */
    private const PROVIDERS = [
        GenericMcpCapabilityProvider::class,
        WordpressCapabilityProvider::class,
        ArvanCapabilityProvider::class,
        RestCapabilityProvider::class,
        SshCapabilityProvider::class,
    ];

    public function __construct(private Container $container, private AccessControl $access) {}

    /** @return array<string,CapabilityProvider> */
    public function providers(): array
    {
        $providers = [];
        foreach (self::PROVIDERS as $class) {
            $provider = $this->container->make($class);
            $providers[$provider->connector()] = $provider;
        }

        return $providers;
    }

    /** @param Builder<Target> $query */
    public function scope(Builder $query, User $user, ?string $connector = null): void
    {
        $providers = $this->providers();
        if ($connector !== null) {
            // Other connector permissions cannot admit a row of this type.
            // Keep fresh authorization and deny predicates for the selected provider.
            $providers = array_intersect_key($providers, [$connector => true]);
        }
        $query->where(function (Builder $query) use ($providers, $user): void {
            $query->whereRaw('1 = 0');
            foreach ($providers as $type => $provider) {
                $allowed = $this->access->scopeTargets(Target::query(), $user, $provider->permission())
                    ->where('connector_type', $type)->select('targets.id');
                $query->orWhereIn('targets.id', $allowed);
            }
        });
    }

    public function forTarget(Target $target): ?CapabilityProvider
    {
        return $this->providers()[$target->connector_type] ?? null;
    }

    public function fingerprint(User $user, Target $target, CapabilityProvider $provider): string
    {
        return hash('sha256', json_encode([$target->getKey(), $target->connector_type,
            $target->transportAuthorityFingerprint(), $target->operations_paused,
            $provider->authority($user, $target)], JSON_THROW_ON_ERROR));
    }
}
