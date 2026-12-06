<?php

namespace Tests\Feature\GenericRest;

use App\Application\Targets\ConnectionRelayAdministration;
use App\Application\Targets\RestApiOperations;
use App\Application\Targets\TargetTransportBinding;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericRest\GenericRestOAuth;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetAdapter;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthMachineGrant;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Infrastructure\OAuth\DownstreamOAuthStore;
use App\Infrastructure\OAuth\DownstreamOAuthTokens;
use App\Infrastructure\OAuth\DownstreamOAuthVault;
use App\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Cache\FileStore;
use Illuminate\Cache\Repository;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use RuntimeException;
use Tests\TestCase;

/** Independent processes, real shared cache locks and committed SQLite custody; no external provider. */
final class ServiceTokenConcurrencyTest extends TestCase
{
    private string $directory;

    /** @var array<string,int> */
    private array $children = [];

    protected function setUp(): void
    {
        parent::setUp();
        if (! function_exists('pcntl_fork') || ! function_exists('posix_kill')) {
            $this->markTestSkipped('Service-token process fixture needs pcntl and posix.');
        }

        $this->directory = sys_get_temp_dir().'/gateway-service-token-'.bin2hex(random_bytes(12));
        self::assertTrue(mkdir($this->directory, 0700));
        $db = $this->directory.'/fixture.sqlite';
        self::assertTrue(touch($db));
        config()->set([
            'database.default' => 'sqlite',
            'database.connections.sqlite.url' => null,
            'database.connections.sqlite.database' => $db,
            'database.connections.sqlite.busy_timeout' => 5000,
            'database.connections.sqlite.journal_mode' => 'WAL',
            'cache.default' => 'service-token-fixture',
            'cache.stores.service-token-fixture' => ['driver' => 'service-token-fixture'],
            'bridge.http.connect_timeout_seconds' => 1,
            'bridge.http.request_timeout_seconds' => 6,
            'generic_mcp.operation_timeout_seconds' => 6,
        ]);
        DB::purge('sqlite');
        self::assertSame($db, DB::connection()->getDatabaseName());
        self::assertSame(0, Artisan::call('migrate', ['--database' => 'sqlite', '--force' => true]));
        $cacheDirectory = $this->directory.'/cache';
        Cache::extend('service-token-fixture', fn () => new Repository(
            new ServiceTokenFixtureFileStore(new Filesystem, $cacheDirectory),
        ));
        Cache::purge('service-token-fixture');
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return str_ends_with($host, '.example.test') ? ['1.1.1.1'] : [];
            }
        });
        Http::preventStrayRequests();
    }

    protected function tearDown(): void
    {
        foreach ($this->children as $pid) {
            // Only unreaped processes created by this fixture are selected.
            if (pcntl_waitpid($pid, $status, WNOHANG) === 0) {
                posix_kill($pid, SIGKILL);
                pcntl_waitpid($pid, $status);
            }
        }
        ServiceTokenFixtureFileStore::$contentionMarker = null;
        if (isset($this->directory)) {
            DB::purge('sqlite');
            (new Filesystem)->deleteDirectory($this->directory);
        }
        parent::tearDown();
    }

    public static function overlappingRequests(): array
    {
        return [
            'cold grant' => ['cold', true, true, 1, null],
            'expired grant' => ['expired', true, true, 1, null],
            'failed holder then independent acquisition' => ['failed', false, true, 2, null],
            'waiter access revoked' => ['revoked', true, false, 1, 'forbidden'],
            'target paused while waiting' => ['paused', false, false, 1, 'target_paused'],
            'route changed while waiting' => ['route', false, false, 1, 'target_changed'],
            'profile changed while waiting' => ['profile', false, false, 1, 'oauth_profile_changed'],
            'waiter deadline exhausted' => ['deadline', true, false, 1, 'oauth_token_acquisition_pending'],
        ];
    }

    #[DataProvider('overlappingRequests')]
    public function test_overlapping_service_requests_share_only_a_current_grant(
        string $scenario, bool $holderOk, bool $waiterOk, int $tokenCalls, ?string $waiterError,
    ): void {
        [$target, $holder, $waiter] = $this->fixture();
        if ($scenario === 'expired') {
            $this->storeGrant($target, 'expired-fixture', CarbonImmutable::now()->subSeconds(2), 1);
        }
        $this->start($target, $holder, 'holder', $scenario);
        $this->await('holder-token');
        $this->start($target, $waiter, 'waiter', $scenario);
        // This marker is emitted by the real FileStore only after the
        // waiter's atomic add of the already-held lock returned false.
        $this->await('waiter-contended');
        if ($scenario === 'revoked') {
            $waiter->fresh()->forceFill(['access_enabled' => false])->save();
        } elseif ($scenario === 'paused') {
            $target->fresh()->forceFill(['operations_paused' => true])->save();
        } elseif ($scenario === 'route') {
            $relay = ConnectionRelay::query()->create([
                'relay_id' => 'service-fixture-relay', 'display_name' => 'Service fixture Relay',
                'control_host' => '1.1.1.1', 'control_port' => 22, 'control_user' => 'fixture',
                'control_host_key' => 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat('r', 32)),
                'local_socks_port' => 46081,
            ]);
            self::assertTrue(app(ConnectionRelayAdministration::class)->setEnabled($relay, 1, true));
            $routes = app(TargetTransportBinding::class);
            self::assertTrue($routes->change($target, $routes->revision($target), 'service-fixture-relay'));
            $target->refresh();
            self::assertTrue($routes->change($target, $routes->revision($target), null));
        } elseif ($scenario === 'profile') {
            $this->configure($target, 'replacement-fixture-client');
        } elseif ($scenario === 'deadline') {
            $this->await('waiter-result');
        }
        touch($this->directory.'/release-holder');

        $first = $this->workerResult('holder');
        $second = $this->workerResult('waiter');
        self::assertSame($holderOk, $first['ok'], json_encode($first));
        self::assertSame($waiterOk, $second['ok'], json_encode($second));
        self::assertSame($waiterError, $second['error']['code'] ?? null);
        self::assertSame($tokenCalls, $this->countMarkers('-token'));
        self::assertSame((int) $holderOk + (int) $waiterOk, $this->countMarkers('-api'));
        if (! $waiterOk) {
            self::assertTrue($second['retry_safe']);
            self::assertFileDoesNotExist($this->directory.'/waiter-api');
        }
        if ($holderOk && $waiterOk) {
            // No token or private credential is written to test evidence.
            self::assertSame('holder', file_get_contents($this->directory.'/waiter-api'));
        }
        $grants = DownstreamOAuthGrantScope::forTarget($target)->credentials(DownstreamOAuthMachineGrant::PURPOSE);
        self::assertSame(in_array($scenario, ['profile', 'paused', 'route'], true) ? 0 : 1, $grants->count());
        if ($scenario === 'deadline') {
            self::assertGreaterThanOrEqual(750, $second['fixture_elapsed_ms']);
            self::assertLessThan(2500, $second['fixture_elapsed_ms']);
        }
    }

    public function test_abandoned_acquisition_lock_expires_without_a_duplicate_remote_call(): void
    {
        [$target, , $waiter] = $this->fixture();
        $lock = Cache::lock('oauth-machine:'.$target->getKey(), 2);
        self::assertTrue($lock->get());
        // A lost holder has not issued a token request. No force-release or
        // replay; the next independent request waits for normal lease expiry.
        $this->start($target, $waiter, 'waiter', 'abandoned');
        $this->await('waiter-contended');
        $result = $this->workerResult('waiter');
        self::assertTrue($result['ok'], json_encode($result));
        self::assertSame(1, $this->countMarkers('-token'));
        self::assertSame(1, $this->countMarkers('-api'));
        self::assertSame(1, DownstreamOAuthGrantScope::forTarget($target)
            ->credentials(DownstreamOAuthMachineGrant::PURPOSE)->count());
    }

    public function test_committed_grant_is_reusable_even_before_the_holder_releases_its_lock(): void
    {
        [$target, , $waiter] = $this->fixture();
        $lock = Cache::lock('oauth-machine:'.$target->getKey(), 6);
        self::assertTrue($lock->get());
        try {
            $this->start($target, $waiter, 'waiter', 'committed');
            $this->await('waiter-contended');
            $this->storeGrant($target, 'holder-fixture-token', CarbonImmutable::now(), 3600);
            $result = $this->workerResult('waiter');
            self::assertTrue($result['ok'], json_encode($result));
            self::assertTrue($lock->isOwnedByCurrentProcess());
            self::assertSame(0, $this->countMarkers('-token'));
            self::assertSame(1, $this->countMarkers('-api'));
            self::assertSame('holder', file_get_contents($this->directory.'/waiter-api'));
        } finally {
            $lock->release();
        }
    }

    private function storeGrant(Target $target, string $token, CarbonImmutable $issuedAt, int $lifetime): void
    {
        $scope = DownstreamOAuthGrantScope::forTarget($target);
        $binding = DownstreamOAuthProfile::forTarget($target)->encrypted_profile['grant_binding'];
        $tokens = DownstreamOAuthTokens::fromResponse([
            'token_type' => 'Bearer', 'access_token' => $token, 'expires_in' => $lifetime,
        ], $issuedAt, ['read']);
        DB::transaction(static function () use ($scope, $binding, $tokens): void {
            DownstreamOAuthStore::createCredential($scope, DownstreamOAuthMachineGrant::PURPOSE,
                app(DownstreamOAuthVault::class)->seal($scope, ['binding_hash' => $binding, 'tokens' => $tokens->material()]), [
                    'client_id' => 'fixture-client', 'resource_url' => 'https://api.example.test/v1',
                    'binding_hash' => $binding, ...$tokens->expiryMetadata(),
                ]);
        });
    }

    /** @return array{Target,User,User} */
    private function fixture(): array
    {
        $users = [];
        foreach (['holder', 'waiter'] as $label) {
            $users[] = User::query()->create(['name' => $label, 'email' => $label.'@example.test',
                'password' => 'FixturePassword!234', 'role' => 'owner', 'target_scope_mode' => 'all',
                'access_enabled' => true, 'ai_access_enabled' => true]);
        }
        $target = app(GenericRestTargetAdapter::class)->register([
            'target_id' => 'service-fixture', 'display_name' => 'Service fixture',
            'rest_base_url' => 'https://api.example.test/v1',
            'rest_auth_mode' => 'client_credentials', 'rest_spec_source' => 'none',
        ], $users[0]);
        $this->configure($target, 'fixture-client');

        return [$target, $users[0], $users[1]];
    }

    private function configure(Target $target, string $client): void
    {
        $oauth = app(GenericRestOAuth::class);
        $metadata = ['issuer' => 'https://auth.example.test', 'token_endpoint' => 'https://auth.example.test/token',
            'grant_types_supported' => ['client_credentials'], 'token_endpoint_auth_methods_supported' => ['client_secret_basic']];
        $oauth->configure($target, static fn () => true, $oauth->revision($target), $metadata['issuer'],
            $metadata, $client, 'client_secret_basic', 'fixture-secret', ['read'], null);
    }

    private function start(Target $target, User $actor, string $name, string $scenario): void
    {
        DB::disconnect();
        $pid = pcntl_fork();
        if ($pid === -1) {
            throw new RuntimeException('Could not fork service-token fixture.');
        }
        if ($pid === 0) {
            try {
                DB::reconnect();
                ServiceTokenFixtureFileStore::$contentionMarker = $this->directory.'/'.$name.'-contended';
                if ($name === 'waiter' && $scenario === 'deadline') {
                    config()->set(['bridge.http.request_timeout_seconds' => 1, 'generic_mcp.operation_timeout_seconds' => 1]);
                }
                Http::fake(function (Request $request) use ($name, $scenario) {
                    if ($request->url() === 'https://auth.example.test/token') {
                        if (is_file($this->directory.'/'.$name.'-token')) {
                            throw new RuntimeException('Unexpected repeated token request from one actor.');
                        }
                        touch($this->directory.'/'.$name.'-token');
                        if ($name === 'holder') {
                            $this->await('release-holder', 5);
                            if ($scenario === 'failed') {
                                return Http::response(['error' => 'invalid_client'], 400);
                            }
                        }

                        return Http::response(['token_type' => 'Bearer', 'access_token' => $name.'-fixture-token', 'expires_in' => 3600]);
                    }
                    if ($request->url() !== 'https://api.example.test/v1/items' || $request->method() !== 'POST'
                        || is_file($this->directory.'/'.$name.'-api')) {
                        throw new RuntimeException('Unexpected or repeated API operation.');
                    }
                    $source = $request->hasHeader('Authorization', 'Bearer holder-fixture-token') ? 'holder'
                        : ($request->hasHeader('Authorization', 'Bearer waiter-fixture-token') ? 'waiter' : 'invalid');
                    if ($source === 'invalid') {
                        throw new RuntimeException('Unexpected service grant.');
                    }
                    file_put_contents($this->directory.'/'.$name.'-api', $source);

                    return Http::response(['ok' => true]);
                });
                $started = hrtime(true);
                $result = app(RestApiOperations::class)->execute($actor, $target->target_id, 'POST', '/items', ['body_json' => '{}']);
                $result['fixture_elapsed_ms'] = (hrtime(true) - $started) / 1_000_000;
                $resultPath = $this->directory.'/'.$name.'-result';
                file_put_contents($resultPath.'.tmp', json_encode($result, JSON_THROW_ON_ERROR));
                rename($resultPath.'.tmp', $resultPath);
                DB::disconnect();
                exit(0);
            } catch (\Throwable $exception) {
                // Only class in evidence; avoid propagating credential-bearing exception text.
                file_put_contents($this->directory.'/'.$name.'-error', $exception::class);
                exit(3);
            }
        }
        $this->children[$name] = $pid;
        DB::reconnect();
    }

    private function await(string $marker, int $seconds = 8): void
    {
        $deadline = hrtime(true) + $seconds * 1_000_000_000;
        while (! is_file($this->directory.'/'.$marker) && hrtime(true) < $deadline) {
            foreach (['holder', 'waiter'] as $name) {
                if (str_starts_with($marker, $name.'-') && ! str_ends_with($marker, '-result')
                    && is_file($this->directory.'/'.$name.'-result')) {
                    self::fail('Fixture operation finished before '.$marker.': '.file_get_contents($this->directory.'/'.$name.'-result'));
                }
                if (is_file($this->directory.'/'.$name.'-error')) {
                    self::fail('Fixture process failed: '.file_get_contents($this->directory.'/'.$name.'-error'));
                }
            }
            usleep(10000);
        }
        self::assertFileExists($this->directory.'/'.$marker);
    }

    /** @return array<string,mixed> */
    private function workerResult(string $name): array
    {
        $this->await($name.'-result');
        $pid = $this->children[$name];
        $deadline = hrtime(true) + 2_000_000_000;
        do {
            $waited = pcntl_waitpid($pid, $status, WNOHANG);
            if ($waited !== 0) {
                break;
            }
            usleep(10000);
        } while (hrtime(true) < $deadline);
        self::assertSame($pid, $waited);
        unset($this->children[$name]);
        self::assertTrue(pcntl_wifexited($status));
        self::assertSame(0, pcntl_wexitstatus($status));

        return json_decode((string) file_get_contents($this->directory.'/'.$name.'-result'), true, 512, JSON_THROW_ON_ERROR);
    }

    private function countMarkers(string $suffix): int
    {
        return count(glob($this->directory.'/*'.$suffix) ?: []);
    }
}

/** Observe only real lock contention; no artificial lock success/failure. */
final class ServiceTokenFixtureFileStore extends FileStore
{
    public static ?string $contentionMarker = null;

    public function add($key, $value, $seconds)
    {
        $added = parent::add($key, $value, $seconds);
        if (! $added && self::$contentionMarker !== null && str_starts_with($key, 'file-store-lock:oauth-machine:')) {
            touch(self::$contentionMarker);
        }

        return $added;
    }
}
