<?php

namespace App\Infrastructure\OAuth;

use App\Domain\Targets\Target;
use Illuminate\Database\Eloquent\Model;

/**
 * One approved downstream provider configuration per registered Target.
 * The same storage can be used by a future REST connector. Client secrets,
 * provider URLs (including query strings), scopes and registration claims
 * are encrypted; only nonsecret binding identifiers are indexed.
 *
 * @property string $target_record_id
 * @property string $revision
 * @property string $callback_key
 * @property string $binding_id
 * @property string $route_hash
 * @property array<string,mixed> $encrypted_profile
 */
final class DownstreamOAuthProfile extends Model
{
    protected $table = 'downstream_oauth_profiles';

    protected $primaryKey = 'target_record_id';

    public $incrementing = false;

    protected $keyType = 'string';

    protected $fillable = ['target_record_id', 'revision', 'callback_key', 'binding_id', 'route_hash', 'encrypted_profile'];

    protected $hidden = ['encrypted_profile'];

    protected function casts(): array
    {
        return ['encrypted_profile' => 'encrypted:array'];
    }

    public static function forTarget(Target $target): ?self
    {
        return self::query()->find($target->getKey());
    }

    /** Configured route identity, independent of enable/disable availability epochs. */
    public static function routeIdentity(Target $target): string
    {
        return hash('sha256', json_encode([(string) $target->getKey(), $target->getAttribute('relay_record_id'),
            $target->reverse_listener_port, $target->reverse_tunnel_identity], JSON_THROW_ON_ERROR));
    }

    /**
     * Called under the Target lock in the configured-route transaction.
     * An empty route hash is explicitly unapproved, even if the operator
     * later returns to the original route. Preserve registration recovery
     * evidence and existing encrypted personal grants for local cleanup.
     */
    public static function invalidateConfiguredRoute(Target $target): void
    {
        self::query()->whereKey($target->getKey())->update(['route_hash' => '']);
    }

    public function matches(Target $target, string $bindingId): bool
    {
        return $this->target_record_id === (string) $target->getKey()
            && $this->binding_id === $bindingId
            && hash_equals($this->route_hash, self::routeIdentity($target));
    }
}
