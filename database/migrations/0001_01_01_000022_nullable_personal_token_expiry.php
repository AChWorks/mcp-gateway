<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::table('oauth_access_tokens', static function (Blueprint $table): void {
            $table->dateTime('expires_at')->nullable()->change();
        });
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to revert OAuth expiry storage.');
    }
};
