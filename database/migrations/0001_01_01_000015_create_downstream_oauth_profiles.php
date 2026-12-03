<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('downstream_oauth_profiles')) {
            Schema::create('downstream_oauth_profiles', static function (Blueprint $table): void {
                $table->foreignUlid('target_record_id')->primary()->constrained('targets')->cascadeOnDelete();
                $table->string('revision', 64);
                $table->string('callback_key', 64)->unique();
                $table->string('binding_id', 64);
                $table->string('route_hash', 64);
                $table->longText('encrypted_profile');
                $table->timestamps();
            });
        }
        // MariaDB commits CREATE TABLE before the separate constraint DDL.
        // Resume any missing constraint after a stopped migration.
        if (! Schema::hasForeignKey('downstream_oauth_profiles', ['target_record_id'])) {
            Schema::table('downstream_oauth_profiles', static function (Blueprint $table): void {
                $table->foreign('target_record_id')->references('id')->on('targets')->cascadeOnDelete();
            });
        }
        if (! Schema::hasIndex('downstream_oauth_profiles', ['callback_key'], 'unique')) {
            Schema::table('downstream_oauth_profiles', static function (Blueprint $table): void {
                $table->unique('callback_key');
            });
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to remove downstream OAuth profiles.');
    }
};
