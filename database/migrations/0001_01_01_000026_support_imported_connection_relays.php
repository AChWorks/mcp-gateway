<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('connection_relays', static function (Blueprint $table): void {
            $table->string('control_host', 253)->nullable()->change();
            $table->unsignedSmallInteger('control_port')->nullable()->change();
            $table->string('control_user', 128)->nullable()->change();
            $table->text('control_host_key')->nullable()->change();
            // MariaDB commits each ALTER before the migration ledger entry.
            if (! Schema::hasColumn('connection_relays', 'via_relay_id')) {
                $table->ulid('via_relay_id')->nullable();
            }
            if (! Schema::hasColumn('connection_relays', 'via_generation')) {
                $table->string('via_generation', 32)->nullable();
            }
            if (! Schema::hasColumn('connection_relays', 'protocol')) {
                $table->string('protocol', 32)->nullable();
            }
            if (! Schema::hasColumn('connection_relays', 'generation')) {
                $table->string('generation', 32)->nullable();
            }
            if (! Schema::hasColumn('connection_relays', 'configuration_encrypted')) {
                $table->longText('configuration_encrypted')->nullable();
            }
        });
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the matching pre-update backup to revert imported Relay storage.');
    }
};
