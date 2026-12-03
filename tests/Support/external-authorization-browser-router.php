<?php

/**
 * Isolated local-only browser fixture for real Laravel Admin navigation.
 * Invoke explicitly with PHP's built-in server bound to 127.0.0.1 and a
 * disposable SQLite database. This router is never registered in production.
 */
use App\Application\Targets\WpAiBridgeTargetRegistration;
use App\Domain\Targets\Target;
use App\Infrastructure\Http\DnsResolver;
use App\Models\User;
use Illuminate\Contracts\Http\Kernel;
use Illuminate\Http\Client\Request as OutboundRequest;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Route;

require __DIR__.'/../../vendor/autoload.php';

/**
 * Test-only rendezvous, after StartSession loads its file snapshot.
 * Both GETs must overlap with a stale session writer; that writer cannot
 * finish until the HTTP test releases it after both GET responses.
 */
final class BrowserAuthorizationRaceBarrier
{
    public function handle(Request $request, Closure $next)
    {
        $race = $request->query('fixture_race');
        if ($race === null) {
            return $next($request);
        }

        abort_unless(is_string($race) && preg_match('/\A[a-f0-9]{16}\z/D', $race), 400);
        $directory = getenv('GATEWAY_BROWSER_FIXTURE_RACE_DIR');
        abort_unless(is_string($directory) && is_dir($directory), 500);
        $marker = $directory.'/'.$race.'.'.bin2hex(random_bytes(8)).'.ready';
        abort_unless(file_put_contents($marker, 'ready') !== false, 500);

        $deadline = microtime(true) + 12;
        while (count(glob($directory.'/'.$race.'.*.ready') ?: []) < 3) {
            abort_if(microtime(true) > $deadline, 500, 'Concurrent request rendezvous timed out.');
            usleep(10000);
        }

        if ($request->is('__browser__/stale-session-writer')) {
            while (! is_file($directory.'/'.$race.'.release')) {
                abort_if(microtime(true) > $deadline, 500, 'Stale session writer release timed out.');
                usleep(10000);
            }
        }

        return $next($request);
    }
}

$app = require __DIR__.'/../../bootstrap/app.php';
// PHP's CLI-server variable order may omit environment values from $_ENV and
// $_SERVER. Bind only this explicit fixture's existing temporary storage root.
$fixtureStorage = getenv('LARAVEL_STORAGE_PATH');
if (getenv('GATEWAY_BROWSER_FIXTURE') === '1' && getenv('APP_ENV') === 'local'
    && ($_SERVER['REMOTE_ADDR'] ?? '') === '127.0.0.1'
    && is_string($fixtureStorage) && is_dir($fixtureStorage)) {
    $app->useStoragePath($fixtureStorage);
}
$kernel = $app->make(Kernel::class);
$kernel->bootstrap();

if (! $app->environment('local') || getenv('GATEWAY_BROWSER_FIXTURE') !== '1'
    || ($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1') {
    http_response_code(403);
    exit;
}

// Let PHP's loopback-only server deliver real reviewed CSS/JS assets. The
// realpath boundary rejects traversal and symlink escapes from public/.
$assetPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
if (is_string($assetPath) && preg_match('#^/(?:css|js)/[a-zA-Z0-9._/-]+\.(?:css|js)$#D', $assetPath) === 1) {
    $publicRoot = realpath(public_path());
    $candidate = public_path(ltrim($assetPath, '/'));
    $asset = realpath($candidate);
    if (is_string($publicRoot) && is_string($asset) && is_file($asset)
        && ! is_link($candidate) && str_starts_with($asset, $publicRoot.DIRECTORY_SEPARATOR)) {
        return false;
    }
}

// The provider requires public HTTPS client metadata even though this fixture
// is intentionally served on loopback HTTP.
config()->set('bridge.client.id', 'https://gateway.example.test/oauth/client.json');
config()->set('bridge.client.redirect_uri', 'https://gateway.example.test/oauth/targets/callback');
config()->set('bridge.client.jwks_uri', 'https://gateway.example.test/oauth/jwks.json');

$app->instance(DnsResolver::class, new class implements DnsResolver
{
    public function resolve(string $host, ?int $deadlineNs = null): array
    {
        return in_array($host, ['provider.browser.test', 'mcp.browser.test', 'rest.browser.test'], true) ? ['1.1.1.1'] : [];
    }
});

Http::preventStrayRequests();
Http::fake(static function (OutboundRequest $request) {
    // Service OAuth is independent of the existing personal provider. Record
    // only synthetic event names, not credentials or request bodies.
    $serviceIssuer = 'https://provider.browser.test/rest-service';
    $serviceEvent = static function (string $event): void {
        if (file_put_contents(storage_path('rest-service-events'), $event."\n", FILE_APPEND | LOCK_EX) === false) {
            throw new RuntimeException('Service fixture event could not be recorded.');
        }
    };
    if ($request->url() === 'https://provider.browser.test/.well-known/oauth-authorization-server/rest-service'
        && $request->method() === 'GET' && ! $request->hasHeader('Authorization')) {
        $serviceEvent('metadata');

        return Http::response(['issuer' => $serviceIssuer, 'token_endpoint' => $serviceIssuer.'/token',
            'grant_types_supported' => ['client_credentials'], 'token_endpoint_auth_methods_supported' => ['client_secret_basic']]);
    }
    if ($request->url() === $serviceIssuer.'/token' && $request->method() === 'POST') {
        parse_str($request->body(), $form);
        if ($form !== ['grant_type' => 'client_credentials', 'scope' => 'read']) {
            throw new RuntimeException('Unexpected service grant form.');
        }
        foreach (['first', 'second'] as $revision) {
            if ($request->hasHeader('Authorization', 'Basic '.base64_encode('fixture-service:browser-service-secret-'.$revision))) {
                $serviceEvent('token-'.$revision);

                return Http::response(['token_type' => 'Bearer', 'access_token' => 'browser-service-token-'.$revision,
                    'expires_in' => 3600, 'scope' => 'read']);
            }
        }
        $serviceEvent('token-rejected');

        return Http::response(['error' => 'invalid_client'], 401);
    }
    if ($request->url() === 'https://rest.browser.test/service/health' && $request->method() === 'GET') {
        foreach (['first', 'second'] as $revision) {
            if ($request->hasHeader('Authorization', 'Bearer browser-service-token-'.$revision)) {
                $serviceEvent('health-'.$revision);

                return Http::response(['status' => 'fixture']);
            }
        }
        throw new RuntimeException('Unexpected service API credential.');
    }
    if ($request->url() === 'https://rest.browser.test/v1' && $request->method() === 'HEAD') {
        return Http::response('', $request->hasHeader('Authorization') ? 500 : 401);
    }
    if ($request->url() === 'https://rest.browser.test/v1/health' && $request->method() === 'GET') {
        $static = $request->hasHeader('Authorization', 'Bearer browser-rest-static')
            && $request->hasHeader('X-Fixture', 'browser-rest-extra');
        $personal = $request->hasHeader('Authorization', 'Bearer browser-rest-personal');

        return Http::response(['status' => 'fixture'], $static || $personal ? 200 : 401);
    }
    if ($request->url() === 'https://provider.browser.test/.well-known/oauth-authorization-server/rest') {
        $issuer = 'https://provider.browser.test/rest';

        return Http::response([
            'issuer' => $issuer, 'authorization_endpoint' => $issuer.'/authorize',
            'token_endpoint' => $issuer.'/token', 'revocation_endpoint' => $issuer.'/revoke',
            'response_types_supported' => ['code'], 'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'code_challenge_methods_supported' => ['S256'], 'token_endpoint_auth_methods_supported' => ['none'],
            'revocation_endpoint_auth_methods_supported' => ['none'],
        ]);
    }
    if ($request->url() === 'https://provider.browser.test/rest/token') {
        return Http::response(['token_type' => 'Bearer', 'access_token' => 'browser-rest-personal',
            'refresh_token' => 'browser-rest-refresh', 'expires_in' => 3600, 'scope' => 'read']);
    }
    if ($request->url() === 'https://provider.browser.test/rest/revoke') {
        return Http::response('', 200);
    }

    if ($request->url() === 'https://mcp.browser.test/personal') {
        if (! $request->hasHeader('Authorization', 'Bearer browser-personal-access')) {
            return Http::response([], 401, ['WWW-Authenticate' => 'Bearer resource_metadata="https://mcp.browser.test/.well-known/oauth-protected-resource/personal", scope="read"']);
        }
        $wire = json_decode($request->body(), false, 64, JSON_THROW_ON_ERROR);
        $result = match ($wire->method) {
            'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
            'tools/list' => ['tools' => [['name' => 'fixture.read', 'inputSchema' => ['type' => 'object']]]],
            default => throw new RuntimeException('Browser connection test must not execute a tool.'),
        };

        return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id, 'result' => [
            'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result,
        ]]);
    }
    if ($request->url() === 'https://mcp.browser.test/.well-known/oauth-protected-resource/personal') {
        return Http::response(['resource' => 'https://mcp.browser.test/personal',
            'authorization_servers' => ['https://provider.browser.test/personal', 'https://provider.browser.test/alternative'], 'scopes_supported' => ['read']]);
    }
    if (in_array($request->url(), ['https://provider.browser.test/.well-known/oauth-authorization-server/personal',
        'https://provider.browser.test/.well-known/oauth-authorization-server/alternative'], true)) {
        $issuer = 'https://provider.browser.test/'.basename($request->url());

        return Http::response([
            'issuer' => $issuer,
            'authorization_endpoint' => $issuer.'/authorize',
            'token_endpoint' => $issuer.'/token?tenant=fixture',
            'revocation_endpoint' => $issuer.'/revoke',
            'response_types_supported' => ['code'], 'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'code_challenge_methods_supported' => ['S256'], 'token_endpoint_auth_methods_supported' => ['none'],
            'revocation_endpoint_auth_methods_supported' => ['none'],
            'client_id_metadata_document_supported' => true,
        ]);
    }
    if ($request->url() === 'https://provider.browser.test/personal/token?tenant=fixture') {
        return Http::response(['token_type' => 'Bearer', 'access_token' => 'browser-personal-access',
            'refresh_token' => 'browser-personal-refresh', 'expires_in' => 3600, 'scope' => 'read']);
    }
    if ($request->url() === 'https://provider.browser.test/personal/revoke') {
        return Http::response('', 200);
    }
    if ($request->url() === 'https://mcp.browser.test/mcp') {
        if ($request->hasHeader('Authorization') && ! $request->hasHeader('Authorization', 'Bearer browser-fixture-mcp')) {
            return Http::response([], 401);
        }
        $wire = json_decode($request->body(), false, 64, JSON_THROW_ON_ERROR);
        $result = match ($wire->method) {
            'server/discover' => ['supportedVersions' => ['2026-07-28'], 'capabilities' => ['tools' => (object) []]],
            'tools/list' => ['tools' => [['name' => 'fixture.read', 'inputSchema' => ['type' => 'object']]]],
            default => throw new RuntimeException('Browser connection test must not execute a tool.'),
        };

        return Http::response(['jsonrpc' => '2.0', 'id' => $wire->id, 'result' => [
            'resultType' => 'complete', 'cacheScope' => 'private', 'ttlMs' => 0, ...$result,
        ]], 200, ['Content-Type' => 'application/json']);
    }

    if (! str_starts_with($request->url(), 'https://provider.browser.test/')) {
        return Http::response([], 404);
    }

    return match (parse_url($request->url(), PHP_URL_PATH)) {
        '/.well-known/oauth-protected-resource' => Http::response([
            'resource' => 'https://provider.browser.test/wp-json/wp-ai-bridge/v1/mcp',
            'authorization_servers' => ['https://provider.browser.test'],
            'scopes_supported' => ['mcp:use', 'offline_access'],
            'bearer_methods_supported' => ['header'],
        ]),
        '/wp-json/wp-ai-bridge/v1/oauth/token' => Http::response([
            // Disposable local fixture only; the real production callback
            // still verifies state, issuer, signed assertion and durable state.
            'token_type' => 'Bearer',
            'expires_in' => 3600,
            'refresh_token_expires_in' => 7200,
            'access_token' => 'browser-fixture-access',
            'refresh_token' => 'browser-fixture-refresh',
            'scope' => 'mcp:use offline_access',
        ]),
        '/.well-known/oauth-authorization-server' => Http::response([
            'issuer' => 'https://provider.browser.test',
            'authorization_endpoint' => 'https://provider.browser.test/wp-ai-bridge/oauth/authorize',
            'token_endpoint' => 'https://provider.browser.test/wp-json/wp-ai-bridge/v1/oauth/token',
            'revocation_endpoint' => 'https://provider.browser.test/wp-json/wp-ai-bridge/v1/oauth/revoke',
            'client_id_metadata_document_supported' => true,
            'authorization_response_iss_parameter_supported' => true,
            'token_endpoint_auth_methods_supported' => ['private_key_jwt'],
            'token_endpoint_auth_signing_alg_values_supported' => ['RS256'],
            'revocation_endpoint_auth_methods_supported' => ['private_key_jwt'],
            'revocation_endpoint_auth_signing_alg_values_supported' => ['RS256'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'response_types_supported' => ['code'],
            'code_challenge_methods_supported' => ['S256'],
            'scopes_supported' => ['mcp:use', 'offline_access'],
        ]),
        default => Http::response([], 404),
    };
});

// The named production route is decorated only inside this disposable fixture.
$router = app('router');
$router->aliasMiddleware('fixture-authorization-race', BrowserAuthorizationRaceBarrier::class);
$handoffRoute = $router->getRoutes()->getByName('admin.targets.external-authorization');
if ($handoffRoute === null) {
    throw new RuntimeException('Expected Admin external authorization route is absent.');
}
$handoffRoute->middleware('fixture-authorization-race');

// A test-only login bootstrap, never on a production Laravel route.
Route::middleware('web')->get('/__browser__/enter', static function () {
    $owner = User::query()->firstOrCreate(['email' => 'browser-fixture@example.test'], [
        'name' => 'Local Browser Fixture',
        'password' => 'This account only exists in an isolated disposable SQLite DB.',
        'role' => 'owner',
        'target_scope_mode' => 'all',
        'access_enabled' => true,
    ]);

    if (! Target::query()->where('target_id', 'browser-wp')->exists()) {
        app(WpAiBridgeTargetRegistration::class)->register(
            'browser-wp', 'Local Browser WP', 'https://provider.browser.test',
        );
    }

    Auth::login($owner);

    return redirect()->route('admin.targets.show', ['target' => 'browser-wp']);
});

// Deliberately overlaps a GET with a non-handoff Admin session write,
// then saves the older in-memory handoff collection after both GETs finish.
Route::middleware(['web', 'auth', 'fixture-authorization-race'])
    ->get('/__browser__/stale-session-writer', static function (Request $request) {
        $request->session()->put('browser_fixture_unrelated_session_write', 'complete');

        return response('written');
    });

Route::middleware(['web', 'auth'])->get('/__browser__/race-release/{race}', static function (string $race) {
    abort_unless(preg_match('/\A[a-f0-9]{16}\z/D', $race), 400);
    $directory = getenv('GATEWAY_BROWSER_FIXTURE_RACE_DIR');
    abort_unless(is_string($directory) && is_dir($directory), 500);
    // Release only after this request has saved its own session. Otherwise its
    // newer session snapshot can race with and overwrite the stale writer the
    // fixture deliberately needs to preserve for its replay assertion.
    app()->terminating(static function () use ($directory, $race): void {
        if (file_put_contents($directory.'/'.$race.'.release', 'release') === false) {
            throw new RuntimeException('Could not release the test-only stale session writer.');
        }
    });

    return response('', 204);
});

Route::middleware(['web', 'auth'])->get('/__browser__/handoff-present/{handoff}', static function (
    Request $request, string $handoff,
) {
    $pending = $request->session()->get('admin.external_authorization_handoffs', []);

    return response()->json([
        'stale_entry_present' => is_array($pending) && array_key_exists($handoff, $pending),
    ]);
})->where('handoff', '[a-f0-9]{32}');

Route::middleware('web')->get('/__browser__/personal-oauth/{variant}', static function (string $variant) {
    abort_unless(in_array($variant, ['js', 'native'], true), 404);
    $owner = User::query()->firstOrCreate(['email' => 'browser-personal-'.$variant.'@example.test'], [
        'name' => 'Personal OAuth browser fixture',
        'password' => 'isolated-browser-password',
        'role' => 'owner', 'target_scope_mode' => 'all', 'access_enabled' => true,
    ]);
    Auth::login($owner);

    return redirect()->route('admin.targets.create', ['connector_type' => 'generic_mcp']);
});

Route::middleware('web')->get('/__browser__/discovery/{variant}', static function (string $variant) {
    abort_unless(in_array($variant, ['js', 'native'], true), 404);
    $owner = User::query()->firstOrCreate(['email' => 'browser-discovery-'.$variant.'@example.test'], [
        'name' => 'Discovery browser fixture', 'password' => 'isolated-browser-password',
        'role' => 'owner', 'target_scope_mode' => 'all', 'access_enabled' => true,
    ]);
    Target::query()->firstOrCreate(['target_id' => 'browser-discovery-'.$variant], [
        'display_name' => 'Discovery fixture '.$variant,
        'connector_type' => 'ssh_direct', 'connection_state' => 'disconnected',
    ]);
    Target::query()->firstOrCreate(['target_id' => 'browser-discovery-nospec-'.$variant], [
        'display_name' => 'Discovery missing spec '.$variant,
        'connector_type' => 'arvancloud', 'connection_state' => 'disconnected',
    ]);
    Auth::login($owner);

    return redirect()->route('admin.discovery.index', ['target_id' => 'browser-discovery-'.$variant]);
});

if (getenv('GATEWAY_ADMIN_EXPERIENCE_FIXTURE') === '1') {
    require __DIR__.'/admin-experience-browser-fixtures.php';
    require __DIR__.'/admin-group-browser-fixtures.php';
}

$app->handleRequest(Request::capture());
