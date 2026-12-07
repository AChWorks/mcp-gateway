<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Existing Jobs have no durable positive stop acknowledgement.
        // MariaDB may commit the DDL before Laravel records the migration.
        if (! Schema::hasColumn('ssh_command_jobs', 'cancel_stop_acknowledged_at')) {
            Schema::table('ssh_command_jobs', static function (Blueprint $table): void {
                $table->dateTime('cancel_stop_acknowledged_at')->nullable();
            });
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to revert SSH Job stop receipt storage.');
    }
};
