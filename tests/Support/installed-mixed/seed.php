<?php

declare(strict_types=1);

/**
 * CLI-only, disposable installed-Gateway seed program. Invoked against the
 * installed package with real MariaDB, outbound HTTPS, and OpenSSH. No fakes.
 *
 * $argv[1]: init | complete | disable
 */
use App\Application\Access\UserAccessManager;
use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshTargetConnectionService;
use App\Application\Targets\SshTargetRegistration;
use App\Application\Targets\WordpressTargetOperations;
use App\Application\Targets\WpAiBridgeTargetConnectionService;
use App\Application\Targets\WpAiBridgeTargetRegistration;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Domain\Targets\TargetGroup;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetVault;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\OAuth\ClientProfileRegistry;
use App\Infrastructure\OAuth\League\Entities\ClientEntity;
use App\Infrastructure\OAuth\League\Entities\ScopeEntity;
use App\Infrastructure\OAuth\League\Repositories\AccessTokenRepository;
use App\Infrastructure\OAuth\OAuthAuthorizationStore;
use App\Models\User;
use Illuminate\Cache\RateLimiter;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Contracts\Debug\ExceptionHandler;
use Illuminate\Support\Facades\DB;
use League\OAuth2\Server\CryptKey;
use Symfony\Component\Console\Output\ConsoleOutput;

require dirname(__DIR__, 3).'/vendor/autoload.php';
$app = require dirname(__DIR__, 3).'/bootstrap/app.php';
$app->make(Kernel::class)->bootstrap();
// Laravel's CLI exception renderer can return control to PHP without a
// nonzero process status. An installed fixture must stop at the failed stage.
set_exception_handler(static function (Throwable $error): never {
    app(ExceptionHandler::class)->renderForConsole(
        new ConsoleOutput, $error,
    );
    exit(1);
});
function installedMixedFixtureRoot(string $stateFile): string
{
    $root = dirname(base_path());
    if (PHP_SAPI !== 'cli' || ! str_starts_with(basename($root), 'mcp-gateway-installed-112-')
        || realpath($stateFile) !== $root.'/secrets/state.json'
        || config('app.url') !== 'https://11.22.33.45'
        || config('database.default') !== 'mariadb'
        || config('database.connections.mariadb.unix_socket') !== $root.'/db.sock'
        || config('database.connections.mariadb.database') !== 'gateway') {
        throw new RuntimeException('Expected the owned installed mixed fixture.');
    }

    return $root;
}

$stateFile = (string) getenv('MIXED_STATE_FILE');
if ($stateFile === '' || ! str_starts_with($stateFile, '/')) {
    throw new RuntimeException('MIXED_STATE_FILE must be an absolute disposable fixture path.');
}

$save = static function (array $state) use ($stateFile): void {
    $json = json_encode($state, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT);
    if (file_put_contents($stateFile, $json, LOCK_EX) === false) {
        throw new RuntimeException('Cannot write fixture state.');
    }
    chmod($stateFile, 0600);
};
$read = static function () use ($stateFile): array {
    return json_decode((string) file_get_contents($stateFile), true, 512, JSON_THROW_ON_ERROR);
};
$token = static function (int $userId, string $clientId, bool $approve): string {
    $resource = (string) config('oauth.resource');
    if ($approve) {
        app(OAuthAuthorizationStore::class)->approve($userId, $clientId, $resource, ['mcp']);
    }
    $value = app(AccessTokenRepository::class)->getNewToken(
        new ClientEntity($clientId, 'Installed mixed SDK acceptance', ['https://11.22.33.45/fixture/callback']),
        [new ScopeEntity('mcp')],
        (string) $userId,
    );
    $value->setIdentifier(bin2hex(random_bytes(20)));
    $value->setExpiryDateTime((new DateTimeImmutable)->modify('+15 minutes'));
    $value->setPrivateKey(new CryptKey((string) config('oauth.keys.private')));
    app(AccessTokenRepository::class)->persistNewAccessToken($value);

    return $value->toString();
};
$mode = $argv[1] ?? '';
if ($mode === 'init') {
    $registry = app(ClientProfileRegistry::class);
    $registry->register('acceptance');
    $registry->register('capacity');
    $registry->register('ungranted');
    $registry->register('never_granted');

    $owner = app(UserAccessManager::class)->create([
        'name' => 'Installed mixed owner', 'email' => 'mixed-owner@example.invalid',
        'password' => bin2hex(random_bytes(20)),
        'role' => 'owner', 'target_scope_mode' => 'all', 'access_enabled' => true, 'ai_access_enabled' => true,
    ], []);
    $operator = app(UserAccessManager::class)->create([
        'name' => 'Installed mixed operator', 'email' => 'mixed-operator@example.invalid',
        'password' => bin2hex(random_bytes(20)),
        'role' => 'operator', 'target_scope_mode' => 'selected', 'access_enabled' => true, 'ai_access_enabled' => true,
    ], []);

    // Exercise the real Owner-configurable DB settings, not just .env defaults.
    $settings = app(OperationalSettings::class);
    $longTimeout = (int) (getenv('MIXED_SSH_LONG_TIMEOUT') ?: 0);
    $settings->save($owner, [
        'ssh_command_timeout_seconds' => $longTimeout === 0 ? 60 : $longTimeout,
        'batch_global_active' => 4,
        'batch_user_active' => 2,
        'wp_response_kib' => 96,
        'wp_readonly_response_kib' => 512,
        'wp_connect_timeout_seconds' => 3,
        'wp_request_timeout_seconds' => 9,
        'ssh_transfer_max_kib' => 4096,
        'ssh_transfer_max_seconds' => 30,
        'ssh_command_max_kib' => 512,
        'ssh_command_stdout_kib' => 512,
        'ssh_command_stderr_kib' => 512,
        'ssh_file_read_window_kib' => 512,
        'ssh_file_write_window_kib' => 512,
        'wp_ability_input_kib' => 1024,
    ], $settings->state()['version']);

    $wp = app(WpAiBridgeTargetRegistration::class)->register(
        'mixed-wp', 'Disposable real WordPress', 'https://11.22.33.44',
    );
    $sshd = app(SshTargetRegistration::class)->register(
        'mixed-ssh', 'Disposable real OpenSSH', '11.22.33.46', 46231,
        (string) getenv('MIXED_SSH_USER'),
        trim((string) file_get_contents((string) getenv('MIXED_SSH_HOST_PUB'))),
        'password', trim((string) file_get_contents((string) getenv('MIXED_SSH_PASSWORD_FILE'))), null,
    );
    $verified = app(SshTargetConnectionService::class)->test($sshd);
    if ($verified !== '11.22.33.46') {
        throw new RuntimeException('Host-key-pinned SSH failed to verify exact namespace destination.');
    }
    DB::table('user_target_access')->insert([
        'user_id' => $operator->getKey(), 'target_record_id' => $wp->getKey(), 'allowed' => true,
    ]);
    $url = app(WpAiBridgeTargetConnectionService::class)->begin($wp);
    $save([
        'wp_target' => $wp->target_id, 'ssh_target' => $sshd->target_id,
        'owner_id' => $owner->getKey(), 'operator_id' => $operator->getKey(),
        'authorize_url' => $url,
        'gateway_source_version' => trim((string) file_get_contents(base_path('VERSION'))),
    ]);
    echo "Fixture registered: one WordPress and one verified OpenSSH Target; OAuth consent pending.\n";
} elseif (in_array($mode, ['complete', 'relay-complete'], true)) {
    if ($mode === 'relay-complete') {
        installedMixedFixtureRoot($stateFile);
    }
    $state = $read();
    $callback = json_decode((string) file_get_contents((string) getenv('MIXED_CALLBACK_FILE')), true, 512, JSON_THROW_ON_ERROR);
    parse_str((string) parse_url((string) $state['authorize_url'], PHP_URL_QUERY), $query);
    if (($query['state'] ?? null) !== ($callback['state'] ?? null)) {
        throw new RuntimeException('Real WordPress callback state mismatch.');
    }
    $wp = app(WpAiBridgeTargetConnectionService::class)->completeCallback(
        (string) $callback['state'], (string) $callback['code'], (string) $callback['iss'], null,
    );
    // Direct comparison uses the very same downstream grant and WordPress
    // principal. Never export the refresh token or log any bearer.
    $credential = TargetCredential::query()->where('target_record_id', $wp->id)
        ->where('purpose', WpAiBridgeTargetVault::PURPOSE)->sole();
    $direct = app(WpAiBridgeTargetVault::class)->openCredential($wp, $credential);
    if ($direct['client_id'] !== 'https://11.22.33.45/oauth/client.json'
        || ! str_starts_with($direct['resource_url'], 'https://11.22.33.44/')) {
        throw new RuntimeException('Unexpected disposable downstream grant identity.');
    }
    $permalinkMode = getenv('MIXED_WP_PERMALINK_MODE') ?: 'pretty';
    $resourceQuery = parse_url($direct['resource_url'], PHP_URL_QUERY);
    parse_str((string) $resourceQuery, $routing);
    if (($permalinkMode === 'plain' && ! str_starts_with((string) ($routing['rest_route'] ?? ''), '/wp-ai-bridge/'))
        || ($permalinkMode === 'pretty' && ($resourceQuery !== null || ! str_contains($direct['resource_url'], '/wp-json/')))) {
        throw new RuntimeException('Installed WordPress resource does not match the requested permalink mode.');
    }
    if ($mode === 'relay-complete' && ($wp->target_id !== $state['wp_target']
        || $wp->transportKind() !== 'relay' || hash_equals($state['wp_direct']['access_token'], $direct['access_token']))) {
        throw new RuntimeException('Relay callback did not produce a fresh grant on the selected Target.');
    }
    $state['wp_direct'] = ['resource' => $direct['resource_url'], 'access_token' => $direct['access_token']];
    if ($mode === 'complete') {
        $state['owner_token'] = $token((int) $state['owner_id'], 'https://mixed-sdk.example.test/allowed', true);
        $state['capacity_token'] = $token((int) $state['owner_id'], 'https://mixed-sdk.example.test/capacity', true);
        $state['operator_token'] = $token((int) $state['operator_id'], 'https://mixed-sdk.example.test/allowed', true);
        // A once-authorized second profile is disabled after minting: even its
        // previously valid signed bearer must become unusable immediately.
        // The real repository must reject minting for an enabled but never-granted
        // identity. No signed bearer may be fabricated to bypass this boundary.
        try {
            $token((int) $state['owner_id'], 'https://mixed-sdk.example.test/never-granted', false);
            throw new LogicException('Never-granted OAuth client unexpectedly received a bearer.');
        } catch (RuntimeException $exception) {
            if (! str_contains($exception->getMessage(), 'No active OAuth authorization matches')) {
                throw $exception;
            }
            $state['never_granted_mint_denied'] = true;
        }
        $state['disabled_profile_token'] = $token((int) $state['owner_id'], 'https://mixed-sdk.example.test/ungranted', true);
        app(ClientProfileRegistry::class)->disable('ungranted');
    }
    $save($state);
    echo "Real WordPress authorization-code + signed client assertion succeeded (redacted).\n";
} elseif ($mode === 'wp-parity') {
    installedMixedFixtureRoot($stateFile);
    $state = $read();
    $owner = User::query()->findOrFail($state['owner_id']);
    $target = Target::query()->where('target_id', $state['wp_target'])->firstOrFail();
    $profile = $argv[2] ?? '';
    $settings = app(OperationalSettings::class);
    if ($profile === 'grant') {
        $credential = TargetCredential::query()->where('target_record_id', $target->id)
            ->where('purpose', WpAiBridgeTargetVault::PURPOSE)->sole();
        $current = app(WpAiBridgeTargetVault::class)->openCredential($target, $credential);
        $result = ['same_downstream_grant' => $current['client_id'] === 'https://11.22.33.45/oauth/client.json'
            && $current['resource_url'] === $state['wp_direct']['resource']
            && hash_equals($current['access_token'], $state['wp_direct']['access_token'])];
    } elseif (in_array($profile, ['fixture', 'default'], true)) {
        // Exercise the real default fallback, not a hardcoded 64 KiB override.
        $settings->save($owner, ['wp_response_kib' => $profile === 'fixture' ? 96 : null], $settings->state()['version']);
        $result = ['response_bytes' => $settings->responseLimitBytes(false),
            'readonly_bytes' => $settings->responseLimitBytes(true)];
    } elseif (in_array($profile, ['publish-budget', 'publish-budget-restore'], true)) {
        // Deliberately distinguish generic Ability input from the fixed
        // create-only operation and the provider's returned JSON envelope.
        $small = $profile === 'publish-budget';
        $settings->save($owner, [
            'wp_ability_input_kib' => $small ? 16 : 1024,
            'wp_response_kib' => $small ? 512 : 96,
        ], $settings->state()['version']);
        $result = [
            'generic_input_bytes' => $settings->wpAbilityInputBytes(),
            'response_bytes' => $settings->responseLimitBytes(false),
        ];
    } elseif (in_array($profile, ['publish-grant', 'publish-grant-restore'], true)) {
        // Temporary grant on the existing disposable scoped operator. Only
        // its selected WordPress Target belongs to this fixture-owned group.
        $userId = $state['operator_id'];
        $name = 'Installed parity narrow publication';
        $result = DB::transaction(static function () use ($profile, $userId, $target, $name): array {
            $group = TargetGroup::query()->where('name', $name)->first();
            if ($profile === 'publish-grant-restore') {
                $group?->delete(); // All group-owned rows cascade; direct scope unchanged.

                return ['grant' => false];
            }
            if ($group !== null) {
                throw new RuntimeException('Unexpected preexisting publication fixture group.');
            }
            $group = TargetGroup::query()->create(['name' => $name]);
            $groupId = $group->getKey();
            $timestamps = ['created_at' => now(), 'updated_at' => now()];
            DB::table('target_group_targets')->insert(['target_group_id' => $groupId, 'target_record_id' => $target->id] + $timestamps);
            DB::table('target_group_users')->insert(['target_group_id' => $groupId, 'user_id' => $userId] + $timestamps);
            DB::table('target_group_permission_denials')->insert([
                'target_group_id' => $groupId, 'permission' => GatewayPermission::WordpressAbilitiesExecuteMutating->value,
            ] + $timestamps);
            DB::table('wordpress_publish_group_grants')->insert([
                'target_group_id' => $groupId, 'user_id' => $userId,
            ] + $timestamps);

            return ['grant' => true];
        });
    } elseif ($profile === 'diagnostic') {
        $reference = $argv[3] ?? '';
        if (! preg_match('/^[A-Za-z0-9_-]{1,128}$/D', $reference)) {
            throw new RuntimeException('Invalid disposable diagnostic reference.');
        }
        $event = DB::table('activity_events')->where('correlation_id', $reference)
            ->where('target_id', $target->target_id)->where('operation', 'wordpress-ability-execute')->sole();
        $details = json_decode((string) $event->diagnostic_context, true, 512, JSON_THROW_ON_ERROR);
        $result = ['outcome' => $event->outcome, 'error_code' => $event->error_code,
            'failure_origin' => $details['failure_origin'] ?? null, 'limit_bytes' => $details['limit_bytes'] ?? null,
            'retry_safe' => $details['retry_safe'] ?? null];
    } else {
        throw new RuntimeException('Unsupported disposable parity setting operation.');
    }
    echo json_encode($result, JSON_THROW_ON_ERROR)."\n";
} elseif ($mode === 'personal-oauth') {
    require __DIR__.'/generic-mcp-oauth-seed.php';
    $qualification = new InstalledPersonalOAuthQualification(installedMixedFixtureRoot($stateFile), $read());
    echo json_encode($qualification->run($argv[2] ?? '', $save, $token), JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT)."\n";
} elseif ($mode === 'generic-mcp') {
    require __DIR__.'/generic-mcp-seed.php';
    echo json_encode(qualifyGenericMcpSeed(installedMixedFixtureRoot($stateFile), $argv[2] ?? ''), JSON_THROW_ON_ERROR)."\n";
} elseif ($mode === 'rest') {
    require __DIR__.'/rest-seed.php';
    echo json_encode(qualifyInstalledRest(installedMixedFixtureRoot($stateFile), $read(), $argv[2] ?? ''), JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT)."\n";
} elseif ($mode === 'relay') {
    require __DIR__.'/relay-seed.php';
    $result = installedRelaySeed(installedMixedFixtureRoot($stateFile), $argv[2] ?? '', $read(), $save);
    echo json_encode($result, JSON_THROW_ON_ERROR)."\n";
} elseif (in_array($mode, ['wp-oauth-lifecycle', 'wp-oauth-schedule'], true)) {
    require __DIR__.'/wp-oauth-lifecycle.php';
    $root = installedMixedFixtureRoot($stateFile);
    $result = $mode === 'wp-oauth-schedule'
        ? installedOAuthScheduler($root)
        : qualifyInstalledWordpressOAuth($root, $read(), $save);
    echo json_encode($result, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT)."\n";
} elseif ($mode === 'route-fanout') {
    installedMixedFixtureRoot($stateFile);
    require __DIR__.'/route-fanout.php';
    echo json_encode(measureInstalledRouteFanout(), JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT)."\n";
} elseif ($mode === 'ssh-rate-policy') {
    // Exercise the actual Owner settings across independent HTTP workers,
    // with the already-populated shared counters. Do not clear any limiter.
    installedMixedFixtureRoot($stateFile);
    $state = $read();
    $target = Target::query()->where('target_id', $state['ssh_target'])->sole();
    $owner = User::query()->findOrFail($state['owner_id']);
    $settings = app(OperationalSettings::class);
    $key = 'ssh-file:'.hash('sha256', (string) $target->getKey()).':rate';
    $limiter = app(RateLimiter::class);
    $phase = $argv[2] ?? '';
    $before = $limiter->attempts($key);
    if ($phase === 'block') {
        if ($settings->sshFileOperationsPerMinute() !== 30 || $settings->sshCommandOperationsPerMinute() !== 30) {
            throw new RuntimeException('Unexpected initial SSH operation policy.');
        }
        $settings->save($owner, [
            'ssh_file_operations_per_minute' => 1,
            'ssh_command_operations_per_minute' => 64,
        ], $settings->state()['version']);
    } elseif ($phase === 'raise') {
        // The new real Owner override, not a fixture counter reset or
        // sleep, permits the subsequent independent Python client.
        $settings->save($owner, ['ssh_file_operations_per_minute' => 64], $settings->state()['version']);
        if ($limiter->remaining($key, $settings->sshFileOperationsPerMinute()) < 3) {
            throw new RuntimeException('Raised SFTP budget cannot admit the three upcoming client operations.');
        }
    } elseif ($phase === 'restore') {
        $settings->save($owner, [
            'ssh_file_operations_per_minute' => null,
            'ssh_command_operations_per_minute' => null,
        ], $settings->state()['version']);
        if ($settings->sshFileOperationsPerMinute() !== 30 || $settings->sshCommandOperationsPerMinute() !== 30) {
            throw new RuntimeException('Could not restore the existing default SSH policy.');
        }
    } else {
        throw new RuntimeException('Unknown disposable rate qualification phase.');
    }
    $after = $limiter->attempts($key);
    // A window may expire naturally between the two observations.
    if ($before !== $after && $after !== 0) {
        throw new RuntimeException('Settings change unexpectedly mutated the existing SFTP counter.');
    }
    echo json_encode(['phase' => $phase, 'sftp_attempts_before' => $before, 'sftp_attempts_after' => $after,
        'sftp_operations_per_minute' => $settings->sshFileOperationsPerMinute(),
        'command_operations_per_minute' => $settings->sshCommandOperationsPerMinute()], JSON_THROW_ON_ERROR)."\n";
} elseif ($mode === 'disable') {
    $state = $read();
    DB::table('users')->where('id', $state['owner_id'])->update(['access_enabled' => false]);
    echo "Previously authorized Gateway owner disabled; existing bearer must fail closed.\n";
} elseif ($mode === 'diagnose') {
    $state = $read();
    $target = Target::query()->where('target_id', $state['wp_target'])->firstOrFail();
    $owner = User::query()->findOrFail($state['owner_id']);
    installedMixedFixtureRoot($stateFile);
    $operations = app(WordpressTargetOperations::class);
    $modern = getenv('MIXED_MCP_ADAPTER_VERSION') !== '0.6.1';
    $evidence = [];
    foreach (['cold_read', 'warm_read', 'warm_execute'] as $phase) {
        $readOnly = $phase !== 'warm_execute';
        $name = $readOnly ? 'wordpress-abilities-read' : 'wordpress-ability-execute';
        $before = DB::table('activity_events')->where('operation', $name)->where('target_id', $target->target_id)->pluck('id')->all();
        $result = $readOnly
            ? $operations->read($owner, $target->target_id, 'wp-ai-bridge/bridge-info')
            : $operations->execute($owner, $target->target_id, 'wp-ai-bridge/bridge-info', []);
        if (! $result['ok']) {
            throw new RuntimeException('Real downstream diagnostic: '.json_encode($result['error'], JSON_THROW_ON_ERROR));
        }
        $event = DB::table('activity_events')->where('operation', $name)->where('target_id', $target->target_id)
            ->whereNotIn('id', $before)->sole();
        $details = json_decode((string) $event->diagnostic_context, true, 512, JSON_THROW_ON_ERROR);
        $calls = $details['timing']['outbound_calls'] ?? null;
        $expected = $modern ? ($readOnly ? 1 : 2) : ($readOnly ? 4 : 5);
        if ($phase === 'cold_read') {
            // A cold observation costs one extra server/discover request.
            $expected++;
        }
        if ($calls !== $expected) {
            throw new RuntimeException('Installed protocol traffic did not match '.$phase.': '.json_encode($calls, JSON_THROW_ON_ERROR));
        }
        $evidence[$phase] = ['expected_outbound_calls' => $expected, 'timing' => $details['timing']];
    }
    echo json_encode(['adapter' => getenv('MIXED_MCP_ADAPTER_VERSION'), 'operations' => $evidence], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT)."\n";
} elseif ($mode === 'report') {
    $state = $read();
    $summary = [
        'gateway_source_version' => $state['gateway_source_version'],
        'wp_target' => $state['wp_target'], 'ssh_target' => $state['ssh_target'],
        'targets' => DB::table('targets')->select('target_id', 'connector_type', 'connection_state')->get()->toArray(),
        'migrations_count' => DB::table('migrations')->count(),
        'oauth_client_profiles_count' => DB::table('oauth_client_profiles')->count(),
        'owner_operational_settings' => app(OperationalSettings::class)->state(),
        'effective_http_timeouts_seconds' => app(OperationalSettings::class)->httpTimeoutsSeconds(),
        'effective_ssh_transfer_limits' => app(OperationalSettings::class)->sshTransferLimits(),
        'effective_response_limit_bytes' => app(OperationalSettings::class)->responseLimitBytes(false),
        'effective_readonly_response_limit_bytes' => app(OperationalSettings::class)->responseLimitBytes(true),
        'absolute_http_response_bound_bytes' => SafeHttpClient::bufferedResponseCeilingBytes(),
    ];
    echo json_encode($summary, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT)."\n";
} else {
    throw new RuntimeException('Unsupported seed operation.');
}
