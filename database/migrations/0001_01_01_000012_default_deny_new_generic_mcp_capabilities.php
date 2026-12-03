<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;

return new class extends Migration
{
    public function up(): void
    {
        // No existing non-owner account obtains a newly introduced remote
        // service capability merely by upgrading. Existing grants stay intact.
        DB::table('users')->where('role', '!=', 'owner')->select('id')->orderBy('id')
            ->chunkById(200, static function ($users): void {
                $rows = [];
                foreach ($users as $user) {
                    foreach (['mcp.tools.inspect', 'mcp.tools.execute'] as $permission) {
                        $rows[] = ['user_id' => $user->id, 'permission' => $permission,
                            'created_at' => now(), 'updated_at' => now()];
                    }
                }
                DB::table('user_permission_denials')->insertOrIgnore($rows);
            });
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to roll back Generic MCP permission initialization.');
    }
};
