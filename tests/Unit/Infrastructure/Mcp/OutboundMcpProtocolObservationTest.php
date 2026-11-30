<?php

namespace Tests\Unit\Infrastructure\Mcp;

use App\Infrastructure\Mcp\OutboundMcpProtocolObservation as Observation;
use Closure;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\Repository;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Str;
use Mcp\Schema\Enum\ProtocolVersion;
use RuntimeException;
use Tests\TestCase;

final class OutboundMcpProtocolObservationTest extends TestCase
{
    public function test_logical_expiry_and_concurrent_observations_cannot_delete_or_replace_a_successor(): void
    {
        $directory = sys_get_temp_dir().'/mcp-observation-race-'.Str::random(16);
        File::ensureDirectoryExists($directory);
        $previousDefault = config('cache.default');
        $files = new class extends Filesystem
        {
            public ?string $pausedPath = null;

            public ?Closure $afterRead = null;

            public function get($path, $lock = false)
            {
                $contents = parent::get($path, $lock);
                if ($path === $this->pausedPath && $lock && $this->afterRead !== null) {
                    $resume = $this->afterRead;
                    $this->afterRead = null;
                    $resume();
                }

                return $contents;
            }
        };
        $store = new FileStore($files, $directory);
        Cache::extend('mcp-observation-race', static fn () => new Repository($store));
        config()->set('cache.stores.mcp-observation-race', ['driver' => 'mcp-observation-race']);
        config()->set('cache.default', 'mcp-observation-race');
        $target = 'immutable-target';
        $current = static function (): void {};
        try {
            $old = Observation::remember($target, 'grant-route-material-one', ProtocolVersion::V2025_11_25, null, $current);
            self::assertNotNull($old);
            self::assertNull(Observation::version($old, 'other-binding'));
            self::assertSame(ProtocolVersion::V2025_11_25, Observation::version($old, 'grant-route-material-one'));
            $this->travel(301)->seconds();
            $next = null;
            $files->pausedPath = $store->path(Observation::key($target));
            $files->afterRead = static function () use ($target, $old, $current, &$next): void {
                $next = Observation::remember($target, 'grant-route-material-two', ProtocolVersion::V2026_07_28, $old, $current);
            };
            $stale = Observation::read($target);
            self::assertSame($old, $stale);
            self::assertNull(Observation::version($stale, 'grant-route-material-one'));
            self::assertNotNull($next);
            self::assertSame($next, Observation::read($target));
            // Stale in-flight negotiation/failure must not overwrite or remove the successor.
            self::assertNull(Observation::remember($target, 'grant-route-material-one', ProtocolVersion::V2025_11_25, $stale, $current));
            Observation::forgetIfCurrent($target, $stale);
            self::assertSame($next, Observation::read($target));
            self::assertSame(ProtocolVersion::V2026_07_28, Observation::version($next, 'grant-route-material-two'));
            self::assertCount(1, File::allFiles($directory));

            Observation::retire($target);
            self::assertNull(Observation::read($target));
            self::assertNull(Observation::remember($target, 'retired-binding', ProtocolVersion::V2026_07_28, null,
                static function (): void {
                    throw new RuntimeException('Binding removed.');
                }));
            self::assertCount(0, File::allFiles($directory));
        } finally {
            $this->travelBack();
            config()->set('cache.default', $previousDefault);
            Cache::purge('mcp-observation-race');
            File::deleteDirectory($directory);
        }
    }
}
