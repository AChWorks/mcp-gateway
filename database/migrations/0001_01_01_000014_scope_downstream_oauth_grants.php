<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Existing WordPress grants, flows and unresolved remote effects remain
        // the same records. Only their storage ownership is generalized.
        $tables = [
            'wp_ai_bridge_credential_metadata' => 'downstream_oauth_credential_metadata',
            'wp_ai_bridge_oauth_flows' => 'downstream_oauth_flows',
            'wp_ai_bridge_refresh_intents' => 'downstream_oauth_refresh_intents',
            'wp_ai_bridge_revocation_intents' => 'downstream_oauth_revocation_intents',
        ];
        foreach ($tables as $old => $current) {
            if (Schema::hasTable($old) && Schema::hasTable($current)) {
                throw new RuntimeException('Ambiguous downstream OAuth storage; restore or reconcile the pre-upgrade database.');
            }
            if (Schema::hasTable($old)) {
                Schema::rename($old, $current);
            }
            if (! Schema::hasTable($current)) {
                throw new RuntimeException('Missing downstream OAuth storage: '.$current);
            }
        }

        // Metadata is addressed by credential ID, not provider-specific
        // URL lengths. The old client/binding index has no runtime reader.
        $metadata = 'downstream_oauth_credential_metadata';
        if (Schema::hasIndex($metadata, 'wp_credential_client_binding_idx')) {
            Schema::table($metadata, static function (Blueprint $table): void {
                $table->dropIndex('wp_credential_client_binding_idx');
            });
        }
        foreach (['client_id', 'resource_url'] as $field) {
            if (Schema::getColumnType($metadata, $field) !== 'text') {
                Schema::table($metadata, static function (Blueprint $table) use ($field): void {
                    $table->text($field)->change();
                });
            }
        }
        $this->scope('target_credentials', ['target_record_id', 'connector_type', 'purpose'],
            'target_credential_purpose_unique', 'target_credential_owner_unique');
        foreach ([
            'downstream_oauth_flows' => 'wp_ai_bridge_oauth_flows_target_record_id_unique',
            'downstream_oauth_refresh_intents' => 'wp_ai_bridge_refresh_intents_target_record_id_unique',
            'downstream_oauth_revocation_intents' => 'wp_ai_bridge_revocation_intents_target_record_id_unique',
        ] as $table => $oldIndex) {
            $this->scope($table, ['target_record_id'], $oldIndex, $table.'_owner_unique');
        }
    }

    /** @param list<string> $identity */
    private function scope(string $table, array $identity, string $oldIndex, string $newIndex): void
    {
        if (! Schema::hasColumn($table, 'owner_user_id')) {
            Schema::table($table, static function (Blueprint $blueprint): void {
                $blueprint->foreignId('owner_user_id')->nullable();
            });
        }
        if (! Schema::hasForeignKey($table, ['owner_user_id'])) {
            Schema::table($table, static function (Blueprint $blueprint): void {
                $blueprint->foreign('owner_user_id')->references('id')->on('users')->cascadeOnDelete();
            });
        }

        // A nullable column alone does not provide uniqueness for a
        // Target-owned grant in SQLite/MySQL/MariaDB. Keep a physical,
        // checked slot for portable indexes and ordinary backup/restore.
        // The slot is not a second principal: null owner maps to 0.
        if (! Schema::hasColumn($table, 'owner_slot')) {
            $constraint = $table.'_owner_slot_check';
            $check = 'CHECK (owner_slot = COALESCE(owner_user_id, 0))';
            if (DB::getDriverName() === 'sqlite') {
                // SQLite ADD COLUMN supports a cross-column CHECK.
                DB::statement('ALTER TABLE '.$table.' ADD COLUMN owner_slot INTEGER NOT NULL DEFAULT 0'.
                    ' CONSTRAINT '.$constraint.' '.$check);
            } else {
                // MySQL column-level CHECK may reference only that column.
                // Add the column and named table constraint in one atomic DDL
                // operation, so an interrupted upgrade never leaves an
                // owner_slot column without its invariant. ON DELETE CASCADE
                // deletes the owned row; no referential update can bypass it.
                DB::statement('ALTER TABLE '.$table.' ADD COLUMN owner_slot BIGINT UNSIGNED NOT NULL DEFAULT 0,'.
                    ' ADD CONSTRAINT '.$constraint.' '.$check);
            }
        }
        if (! Schema::hasIndex($table, $newIndex)) {
            Schema::table($table, static function (Blueprint $blueprint) use ($identity, $newIndex): void {
                $blueprint->unique([...$identity, 'owner_slot'], $newIndex);
            });
        }
        // The new unique index must exist first; the old index may supply
        // the Target FK index on MySQL-family engines.
        if (Schema::hasIndex($table, $oldIndex)) {
            Schema::table($table, static function (Blueprint $blueprint) use ($oldIndex): void {
                $blueprint->dropUnique($oldIndex);
            });
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade database and code; delegated grants cannot be collapsed into a single Target-owned grant.');
    }
};
