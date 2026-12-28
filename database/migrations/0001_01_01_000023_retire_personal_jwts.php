<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        DB::table('oauth_access_tokens')->where('client_id', 'personal')
            ->whereNull('revoked_at')->whereRaw('length(id) = 80')
            ->update(['revoked_at' => now(), 'updated_at' => now()]);
    }

    public function down(): void
    {
        throw new RuntimeException('Revoked personal credentials cannot be reactivated.');
    }
};
