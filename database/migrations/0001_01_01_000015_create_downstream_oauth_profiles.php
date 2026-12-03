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
    }

    public function down(): void
    {
        throw new RuntimeException('Restore the verified pre-upgrade backup to remove downstream OAuth profiles.');
    }
};
