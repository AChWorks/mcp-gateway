<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Every existing Job was launched with the historical 1 MiB capture
        // policy. Persist that fact; never reinterpret it using current config.
        // MariaDB may commit the DDL before Laravel records the migration.
        if (! Schema::hasColumn('ssh_command_jobs', 'capture_limit_bytes')) {
            Schema::table('ssh_command_jobs', static function (Blueprint $table): void {
                $table->unsignedBigInteger('capture_limit_bytes')->default(1048576);
            });
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to revert SSH Job capture policy storage.');
    }
};
