<?php

namespace App\Application\Discovery;

use App\Application\Targets\RestApiOperations;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;
use App\Models\User;
use Closure;

final readonly class RestCapabilityProvider implements CapabilityProvider
{
    public function __construct(private RestApiOperations $operations) {}

    public function connector(): string
    {
        return GenericRestTargetConfig::TYPE;
    }

    public function permission(): GatewayPermission
    {
        return GatewayPermission::RestApiInspect;
    }

    public function authority(User $user, Target $target): string
    {
        $config = GenericRestTargetConfig::forTarget($target);

        return hash('sha256', json_encode([$config?->binding_id, $config?->base_url,
            $config?->catalogRevision(), GenericRestTargetConfig::credential($target)?->authorityFingerprint()], JSON_THROW_ON_ERROR));
    }

    public function page(User $user, Target $target, ?string $cursor, int $limit, Closure $guard, ?Closure $matches): CapabilityPage
    {
        $result = $this->operations->catalog($user, $target->target_id, (int) ($cursor ?? 0), $limit,
            summaryOnly: true, discoveryGuard: $guard, summaryFilter: $matches === null ? null : fn (array $operation): bool => $matches(HttpCapabilityProjection::entry($operation)));

        return HttpCapabilityProjection::page($result);
    }

    public function detail(User $user, Target $target, array $identity, Closure $guard): array
    {
        if (! HttpCapabilityProjection::validIdentity($identity)) {
            return ['ok' => false, 'error' => 'invalid_identity'];
        }
        $result = $this->operations->catalog($user, $target->target_id, 0, 1,
            exactMethod: $identity['method'], exactPath: $identity['path'], discoveryGuard: $guard);

        return HttpCapabilityProjection::detail($result, $identity, $target->target_id, 'rest-api-request',
            'Use an explicit relative path, or the exact path template with parameters grouped by location; the catalog never grants execution authority.');
    }
}
