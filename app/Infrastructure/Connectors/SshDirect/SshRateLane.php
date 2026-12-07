<?php

namespace App\Infrastructure\Connectors\SshDirect;

use App\Application\Operations\OperationalSettings;

enum SshRateLane: string
{
    case Command = 'ssh-command';
    case File = 'ssh-file';

    public function key(string $targetRecordId): string
    {
        return $this->value.':'.hash('sha256', $targetRecordId).':rate';
    }

    public function limit(OperationalSettings $settings): int
    {
        return match ($this) {
            self::Command => $settings->sshCommandOperationsPerMinute(),
            self::File => $settings->sshFileOperationsPerMinute(),
        };
    }
}
