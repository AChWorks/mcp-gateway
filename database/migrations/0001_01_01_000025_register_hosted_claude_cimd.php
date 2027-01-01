<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        // Never update an existing registration or reset a revoked generation.
        DB::table('oauth_client_profiles')->insert([
            'profile_key' => 'cimd_claude',
            'client_id' => 'https://claude.ai/oauth/mcp-oauth-client-metadata',
            'auth_strategy' => 'cimd_public',
            'generation' => 1, 'disabled_at' => null, 'created_at' => now(), 'updated_at' => now(),
        ]);
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the matching pre-upgrade backup to revert CIMD registration.');
    }
};
