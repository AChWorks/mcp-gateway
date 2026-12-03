<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        if (! Schema::hasTable('generic_rest_target_configs')) {
            Schema::create('generic_rest_target_configs', static function (Blueprint $table): void {
                $table->foreignUlid('target_record_id')->primary()->constrained('targets')->cascadeOnDelete();
                $table->text('base_url');
                $table->string('auth_mode', 32);
                $table->json('auth_options');
                $table->ulid('binding_id');
                $table->text('spec_url')->nullable();
                $table->longText('spec_document')->nullable();
                $table->text('spec_entrypoint')->nullable();
                $table->longText('spec_bundle')->nullable();
                $table->longText('document_auth')->nullable();
                $table->json('reference_origins');
                $table->text('probe_path')->nullable();
                $table->timestamps();
            });
        }
        // MariaDB commits CREATE TABLE before the separate constraint DDL.
        // Resume any missing constraint after a stopped migration.
        if (! Schema::hasForeignKey('generic_rest_target_configs', ['target_record_id'])) {
            Schema::table('generic_rest_target_configs', static function (Blueprint $table): void {
                $table->foreign('target_record_id')->references('id')->on('targets')->cascadeOnDelete();
            });
        }
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to remove Generic REST Target storage.');
    }
};
