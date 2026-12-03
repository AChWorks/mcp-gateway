<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasColumn('generic_mcp_target_configs', 'transport')) {
            Schema::table('generic_mcp_target_configs', static function (Blueprint $table): void {
                $table->string('transport', 20)->default('https');
            });
        }
        if (! Schema::hasColumn('generic_mcp_target_configs', 'ssh_target_record_id')) {
            Schema::table('generic_mcp_target_configs', static function (Blueprint $table): void {
                $table->foreignUlid('ssh_target_record_id')->nullable();
            });
        }
        if (! Schema::hasForeignKey('generic_mcp_target_configs', ['ssh_target_record_id'])) {
            Schema::table('generic_mcp_target_configs', static function (Blueprint $table): void {
                // Keep the dependent service and its diagnostic history. A
                // newly registered parent with the same display ID is never
                // an implicit replacement for the retired immutable record.
                $table->foreign('ssh_target_record_id')->references('id')->on('targets')->nullOnDelete();
            });
        }
        if (! Schema::hasColumn('generic_mcp_target_configs', 'ssh_binding')) {
            Schema::table('generic_mcp_target_configs', static function (Blueprint $table): void {
                $table->string('ssh_binding', 64)->nullable();
            });
        }
        if (! Schema::hasColumn('generic_mcp_target_configs', 'private_service')) {
            Schema::table('generic_mcp_target_configs', static function (Blueprint $table): void {
                $table->longText('private_service')->nullable();
            });
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to remove private MCP service bindings.');
    }
};
