<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        foreach (['generic_rest_target_configs', 'arvan_api_target_configs'] as $name) {
            if (! Schema::hasColumn($name, 'openapi_timeout_seconds')) {
                Schema::table($name, static function (Blueprint $table): void {
                    $table->unsignedBigInteger('openapi_timeout_seconds')->nullable();
                });
            }
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the matching pre-update backup to revert OpenAPI timeouts.');
    }
};
