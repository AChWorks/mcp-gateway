<?php

namespace App\Application\Targets;

use App\Domain\Access\GatewayRole;
use App\Models\User;
use GuzzleHttp\Psr7\Uri;

/**
 * An explicitly approved edit of a compatible existing Target binding.
 * Ordinary retention needs no acknowledgement. A changed identity must not
 * acquire a stored secret through the delegated configuration permission.
 */
final class TargetCredentialReuse
{
    /** @return array<string,list<string>> */
    public static function configurationRules(string $field = 'reuse_saved_credential'): array
    {
        return [$field => ['nullable', 'in:yes']];
    }

    /**
     * Shared acknowledgement and HTTPS compatibility decision. The adapter
     * still owns protocol-specific credential eligibility and its binding.
     *
     * @param  array<string,mixed>  $input
     */
    public static function selectedForHttpsBinding(array $input, ?User $actor, string $previous, string $next): bool
    {
        return self::selectedByOwner($input, $actor) && self::sameHttpsOrigin($previous, $next);
    }

    /** @param array<string,mixed> $input */
    public static function selectedByOwner(array $input, ?User $actor, string $field = 'reuse_saved_credential'): bool
    {
        return ($input[$field] ?? null) === 'yes' && self::isCurrentOwner($actor);
    }

    public static function isCurrentOwner(?User $actor): bool
    {
        return $actor instanceof User && $actor->getRawOriginal('role') === GatewayRole::Owner->value
            && User::query()->whereKey($actor->getKey())->where('role', GatewayRole::Owner->value)
                ->where('access_enabled', true)->exists();
    }

    /** Both URLs have already passed the connector's registered URL policy. */
    public static function sameHttpsOrigin(string $previous, string $next): bool
    {
        $old = new Uri($previous);
        $new = new Uri($next);

        return in_array($old->getScheme(), ['https', 'http'], true) && $new->getScheme() === $old->getScheme()
            && $old->getHost() !== '' && $old->getAuthority() === $new->getAuthority()
            && $old->getUserInfo() === '' && $new->getUserInfo() === '';
    }
}
