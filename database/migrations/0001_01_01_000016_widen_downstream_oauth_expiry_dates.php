<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // MySQL TIMESTAMP cannot represent otherwise valid lifetimes past
        // 2038. Keep the common UTC datetime domain used by the vault.
        foreach (['access_expires_at', 'refresh_expires_at', 'refresh_due_at'] as $column) {
            if (Schema::getColumnType('downstream_oauth_credential_metadata', $column) !== 'datetime') {
                Schema::table('downstream_oauth_credential_metadata', static function (Blueprint $table) use ($column): void {
                    $table->dateTime($column)->nullable()->change();
                });
            }
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to revert OAuth expiry storage.');
    }
};
