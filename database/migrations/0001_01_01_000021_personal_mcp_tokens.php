<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasColumn('oauth_access_tokens', 'personal_label')) {
            Schema::table('oauth_access_tokens', static function (Blueprint $table): void {
                $table->string('personal_label', 100)->nullable();
            });
        }
        DB::table('oauth_client_profiles')->insert([
            'profile_key' => 'personal', 'client_id' => 'personal', 'auth_strategy' => 'personal',
            'generation' => 1, 'disabled_at' => null, 'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to revert personal token storage.');
    }
};
