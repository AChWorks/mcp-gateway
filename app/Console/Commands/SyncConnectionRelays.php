<?php

namespace App\Console\Commands;

use App\Infrastructure\Connectors\Relay\RelayEngine;
use Illuminate\Console\Command;

final class SyncConnectionRelays extends Command
{
    protected $signature = 'gateway:relay-sync';

    protected $description = 'Restore enabled configuration Relays to the local unprivileged engine.';

    public function handle(RelayEngine $engine): int
    {
        if (! $engine->sync()) {
            $this->error('Relay synchronization incomplete. Check the service, socket permissions, saved profiles and port availability.');

            return self::FAILURE;
        }
        $this->info('Enabled configuration Relays synchronized.');

        return self::SUCCESS;
    }
}
