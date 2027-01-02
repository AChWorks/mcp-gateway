<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        foreach (['generic_rest', 'arvan_api', 'generic_mcp', 'wp_ai_bridge'] as $connector) {
            $name = $connector.'_target_configs';
            $columns = in_array($connector, ['generic_rest', 'arvan_api'], true)
                ? ['verify_tls', 'spec_verify_tls'] : ['verify_tls'];
            foreach ($columns as $column) {
                if (! Schema::hasColumn($name, $column)) {
                    Schema::table($name, static function (Blueprint $table) use ($column): void {
                        $table->boolean($column)->default(true);
                    });
                }
            }
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the matching pre-update backup to revert web transport settings.');
    }
};
