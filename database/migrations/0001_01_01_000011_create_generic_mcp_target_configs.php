<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('generic_mcp_target_configs')) {
            Schema::create('generic_mcp_target_configs', static function (Blueprint $table): void {
                $table->foreignUlid('target_record_id')->primary()->constrained('targets')->cascadeOnDelete();
                $table->text('endpoint_url');
                $table->string('auth_mode', 16);
                $table->ulid('binding_id');
                $table->timestamps();
            });
        }
        if (! Schema::hasForeignKey('generic_mcp_target_configs', ['target_record_id'])) {
            Schema::table('generic_mcp_target_configs', static function (Blueprint $table): void {
                $table->foreign('target_record_id')->references('id')->on('targets')->cascadeOnDelete();
            });
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to remove Generic MCP Target storage.');
    }
};
