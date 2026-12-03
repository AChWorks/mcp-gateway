<?php

namespace App\Domain\Targets;

use Illuminate\Database\Eloquent\Concerns\HasUlids;
use Illuminate\Database\Eloquent\Model;

/**
 * Optional presentation only, never a role, consent or operation grant.
 *
 * @property string $id
 * @property string $name
 * @property string $revision
 * @property int|null $owner_user_id
 * @property array<string,mixed> $selection
 * @property list<int>|null $audience
 */
final class DiscoveryProfile extends Model
{
    use HasUlids;

    protected $fillable = ['name', 'revision', 'owner_user_id', 'selection', 'audience'];

    protected $hidden = ['selection', 'audience'];

    protected function casts(): array
    {
        return ['owner_user_id' => 'integer', 'selection' => 'array', 'audience' => 'array'];
    }
}
