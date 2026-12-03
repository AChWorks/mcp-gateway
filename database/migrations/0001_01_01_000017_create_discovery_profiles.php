<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('discovery_profiles')) {
            Schema::create('discovery_profiles', static function (Blueprint $table): void {
                $table->ulid('id')->primary();
                // Null owner means an explicitly shared workspace preset.
                $table->foreignId('owner_user_id')->nullable()->constrained('users')->cascadeOnDelete();
                $table->string('name');
                $table->ulid('revision');
                $table->json('selection');
                // Null audience is all eligible users; [] is nobody.
                $table->json('audience')->nullable();
                $table->timestamps();
            });
        }
        // MariaDB commits CREATE TABLE before the separate constraint DDL.
        // Resume any missing constraint after a stopped migration.
        if (! Schema::hasForeignKey('discovery_profiles', ['owner_user_id'])) {
            Schema::table('discovery_profiles', static function (Blueprint $table): void {
                $table->foreign('owner_user_id')->references('id')->on('users')->cascadeOnDelete();
            });
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to remove discovery profiles.');
    }
};
