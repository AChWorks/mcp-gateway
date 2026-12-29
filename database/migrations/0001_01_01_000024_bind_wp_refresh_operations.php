<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    private const TABLE = 'downstream_oauth_refresh_intents';

    public function up(): void
    {
        Schema::table(self::TABLE, static function (Blueprint $table): void {
            // NULL preserves the original one-shot contract for existing intents and other providers.
            $table->string('wp_operation_id', 64)->nullable();
            $table->dateTime('wp_checked_at')->nullable();
        });
    }

    public function down(): void
    {
        if (DB::table(self::TABLE)->whereNotNull('wp_operation_id')->exists()) {
            throw new RuntimeException('Resolve identified WordPress refreshes before rollback.');
        }
        Schema::table(self::TABLE, static fn (Blueprint $table) => $table->dropColumn(['wp_operation_id', 'wp_checked_at']));
    }
};
