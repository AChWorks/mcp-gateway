<?php

// Run against the extracted, disposable installed-package database only.
// Seed through the installed release's native vaults, not candidate mocks.
use App\Application\Batch\TargetBatchBinding;
use App\Domain\Targets\DiscoveryProfile;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetConfig;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetVault;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpOAuth;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetVault;
use App\Infrastructure\Connectors\GenericRest\RestCatalogSource;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\Relay\ConnectionRelayOnboarding;
use App\Infrastructure\Connectors\SshDirect\SshManagedReverseGateway;
use App\Infrastructure\Connectors\SshDirect\SshTargetBinding;
use App\Infrastructure\Connectors\SshDirect\SshTargetConfig;
use App\Infrastructure\Connectors\SshDirect\SshTargetVault;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetVault;
use App\Infrastructure\Http\Api\OpenApiOperationCatalog;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthGrant;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Infrastructure\OAuth\DownstreamOAuthMachineGrant;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Infrastructure\OAuth\DownstreamOAuthProvider;
use App\Infrastructure\OAuth\DownstreamOAuthRegistration;
use App\Infrastructure\OAuth\DownstreamOAuthStore;
use App\Infrastructure\OAuth\DownstreamOAuthTokens;
use App\Infrastructure\OAuth\DownstreamOAuthVault;
use App\Models\User;
use Carbon\CarbonImmutable;
use Illuminate\Contracts\Console\Kernel;
use Illuminate\Database\Events\QueryExecuted;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Artisan;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use Illuminate\Support\Str;
use Symfony\Component\Process\Process;

$mode = $argv[2] ?? '';
if (! in_array($mode, ['seed', 'verify', 'digest', 'manifest', 'schema', 'observations', 'restart', 'restart-unmatched', 'interrupt', 'personal-seed', 'personal-verify'], true)
    || $argc !== ($mode === 'interrupt' ? 6 : 4)) {
    throw new RuntimeException('Invalid populated migration fixture invocation.');
}
// Laravel's console exception renderer does not necessarily set a process
// exit status when a standalone PHP script (rather than Artisan) fails.
// The fixture owns its process contract, including bootstrap failures.
$fail = static function (Throwable $exception): never {
    fwrite(STDERR, 'FAIL: '.$exception::class.': '.$exception->getMessage()."\n");
    exit(1);
};
try {
    chdir($argv[1]);
    require 'vendor/autoload.php';
    $app = require 'bootstrap/app.php';
    $app->make(Kernel::class)->bootstrap();
} catch (Throwable $exception) {
    $fail($exception);
}
set_exception_handler($fail);

function requireFixture(bool $condition, string $message): void
{
    if (! $condition) {
        throw new RuntimeException($message);
    }
}

requireFixture(app()->environment('testing') && config('database.default') === 'mysql'
    && config('database.connections.mysql.host') === '127.0.0.1'
    && preg_match('/^[a-z0-9_]+_test$/D', DB::getDatabaseName()) === 1,
    'Only the disposable installed-package database is accepted.');

function fixtureId(): string
{
    return (string) Str::ulid();
}

function fixtureInsert(string $table, array $fields): void
{
    DB::table(fixtureOAuthTable($table))->insert(['created_at' => now(), 'updated_at' => now(), ...$fields]);
}

function fixtureTarget(string $slug, string $type, string $state, array $fields = []): Target
{
    $id = fixtureId();
    fixtureInsert('targets', ['id' => $id, 'target_id' => $slug, 'display_name' => $slug,
        'connector_type' => $type, 'connection_state' => $state, ...$fields]);

    return Target::query()->findOrFail($id);
}

function fixtureCredential(Target $target, string $purpose, string $ciphertext, int $revision = 0): TargetCredential
{
    $id = fixtureId();
    $fields = Schema::hasColumn('target_credentials', 'authority_revision') ? ['authority_revision' => $revision] : [];
    fixtureInsert('target_credentials', ['id' => $id, 'target_record_id' => $target->id,
        'connector_type' => $target->connector_type, 'purpose' => $purpose, 'encrypted_payload' => $ciphertext, ...$fields]);

    return TargetCredential::query()->findOrFail($id);
}

function fixtureOAuthTable(string $legacy): string
{
    $current = match ($legacy) {
        'wp_ai_bridge_credential_metadata' => 'downstream_oauth_credential_metadata',
        'wp_ai_bridge_oauth_flows' => 'downstream_oauth_flows',
        'wp_ai_bridge_refresh_intents' => 'downstream_oauth_refresh_intents',
        'wp_ai_bridge_revocation_intents' => 'downstream_oauth_revocation_intents',
        default => $legacy,
    };

    return Schema::hasTable($current) ? $current : $legacy;
}

function fixtureRows(string $table): array
{
    $rows = DB::table(fixtureOAuthTable($table))->get()->map(static function ($row): array {
        $row = (array) $row;
        ksort($row);

        return $row;
    })->all();
    usort($rows, static fn ($a, $b) => strcmp(json_encode($a, JSON_THROW_ON_ERROR), json_encode($b, JSON_THROW_ON_ERROR)));

    return $rows;
}

function fixtureManifest(bool $schemaOnly = false): array
{
    $tables = DB::select('SHOW FULL TABLES WHERE Table_type = "BASE TABLE"');
    $names = array_map(static fn ($row) => (string) array_values((array) $row)[0], $tables);
    sort($names);
    $data = [];
    foreach ($names as $name) {
        requireFixture(preg_match('/^[a-z0-9_]+$/D', $name) === 1, 'Unexpected fixture table name.');
        $ddl = array_values((array) DB::selectOne('SHOW CREATE TABLE '.$name))[1];
        // MySQL's dump/restore can materialize the table's implicit character
        // set on individual column definitions. The identical explicit
        // collation already determines that character set. Ignore only that
        // redundant spelling, not differing collations, constraints, types,
        // defaults, index definitions, column order or retained rows.
        if (preg_match('/^\) ENGINE=.+ DEFAULT CHARSET=(\w+) COLLATE=(\w+)(?: |$)/m', $ddl, $defaults) === 1) {
            $charset = preg_quote($defaults[1], '/');
            $collation = preg_quote($defaults[2], '/');
            $ddl = preg_replace('/^(  `[^`]+` (?:char\(\d+\)|varchar\(\d+\)|(?:tiny|medium|long)?text)) CHARACTER SET '.$charset.'( COLLATE '.$collation.'\b)/m', '$1$2', $ddl);
            requireFixture(is_string($ddl), 'Cannot normalize fixture schema.');
        }
        $data[$name] = $schemaOnly
            ? preg_replace('/ AUTO_INCREMENT=\d+/', '', $ddl)
            : ['schema' => $ddl, 'row_sha256' => hash('sha256', json_encode(fixtureRows($name), JSON_THROW_ON_ERROR))];
    }

    return $data;
}

function fixtureDigest(bool $schemaOnly = false): string
{
    return hash('sha256', json_encode(fixtureManifest($schemaOnly), JSON_THROW_ON_ERROR));
}

function fixtureOpen(Target $target, TargetCredential $credential): array|string
{
    return match ($target->connector_type) {
        'ssh_direct' => app(SshTargetVault::class)->open($target,
            SshTargetConfig::query()->where('target_record_id', $target->id)->sole(), $credential),
        'wp_ai_bridge' => app(WpAiBridgeTargetVault::class)->openCredential($target, $credential),
        'arvancloud' => app(ArvanApiTargetVault::class)->open($target,
            ArvanApiTargetConfig::query()->where('target_record_id', $target->id)->sole(), $credential),
    };
}

function fixtureBatch(Target $target, int $actor, string $state, string $binding, bool $exact): string
{
    $batch = fixtureId();
    $ssh = $target->connector_type === 'ssh_direct';
    $claimed = $state !== 'queued';
    $finished = $state === 'completed';
    $turn = $claimed ? ((int) DB::table('target_batches')->max('last_dispatch_turn') + 1) : 0;
    fixtureInsert('target_batches', [
        'id' => $batch, 'actor_user_id' => $actor, 'source_channel' => 'web',
        'client_identity_hash' => hash('sha256', 'installed-fixture'), 'request_id' => (string) Str::uuid(),
        'request_fingerprint' => hash('sha256', $batch), 'request_intent_hash' => hash('sha256', 'intent-'.$batch),
        'capability_key' => $ssh ? 'ssh.command.run' : 'wordpress.bridge.info',
        'arguments_ciphertext' => Crypt::encryptString(json_encode($ssh ? ['command' => 'printf fixture', 'timeout_seconds' => 10] : [], JSON_THROW_ON_ERROR)),
        'status' => $finished ? 'completed' : ($claimed ? 'running' : 'queued'),
        'last_dispatch_turn' => $turn, 'finished_at' => $finished ? now() : null,
        'execution_mode' => 'rolling', 'parallelism' => 1, 'target_count' => 1,
    ]);
    $id = fixtureId();
    fixtureInsert('target_batch_items', [
        'id' => $id, 'batch_id' => $batch, 'target_record_id' => $target->id,
        'target_id_snapshot' => $target->target_id, 'connector_type_snapshot' => $target->connector_type,
        'target_binding_hash' => $exact ? $binding : hash('sha256', 'obsolete-'.$binding),
        'position' => 0, 'status' => $state, 'dispatch_attempt_id' => $state === 'queued' ? null : (string) Str::uuid(),
        'started_at' => $claimed ? now() : null, 'lease_expires_at' => $claimed ? now()->addMinutes(3) : null,
        'finished_at' => $finished ? now() : null, 'diagnostic_reference' => $finished ? (string) Str::uuid() : null,
        'result_ciphertext' => $finished ? Crypt::encryptString(json_encode(['ok' => true, 'status' => 'completed', 'result' => $ssh ? ['exit_code' => 0, 'stdout' => 'fixture'] : ['fixture' => true]], JSON_THROW_ON_ERROR)) : null,
    ]);

    return $id;
}

/**
 * Real executed SQL boundaries, not simulated migration objects. The child
 * exits before Laravel can write its migration-ledger entry. Closing its DB
 * connection rolls back uncommitted DML but cannot undo MariaDB DDL.
 */
function fixtureInterruptions(): array
{
    return [
        '0001_01_01_000003_preserve_delegated_permission_boundaries' => [['insert ignore into user_permission_denials', 1]],
        '0001_01_01_000004_detach_ssh_login_from_transport' => [['update target_credentials', 1]],
        '0001_01_01_000005_move_reverse_to_target_transport' => [['alter table targets rename column relay_binding_revision', 1]],
        '0001_01_01_000006_add_credential_authority_revision' => [['alter table target_credentials add authority_revision', 1]],
        '0001_01_01_000007_bind_queued_batches_to_credential_authority' => [['update target_batch_items', 2]],
        '0001_01_01_000008_record_batch_dispatch_evidence' => [['alter table target_batch_items add effect_admitted', 1]],
        '0001_01_01_000009_record_ssh_job_attempt_evidence' => [['alter table ssh_command_jobs add original_peer_fingerprint', 1]],
        '0001_01_01_000010_record_target_check_evidence' => [
            ['create table target_check_evidence', 1],
            ['insert ignore into target_check_evidence', 1],
            ['update targets set last_error_check_kind', 1],
        ],
        '0001_01_01_000014_scope_downstream_oauth_grants' => [
            ['rename table wp_ai_bridge_credential_metadata to downstream_oauth_credential_metadata', 1],
            ['alter table target_credentials add column owner_slot', 1],
            ['alter table target_credentials add unique target_credential_owner_unique', 1],
        ],
        '0001_01_01_000015_create_downstream_oauth_profiles' => [
            ['create table downstream_oauth_profiles', 1],
            ['alter table downstream_oauth_profiles add constraint downstream_oauth_profiles_target_record_id_foreign', 1],
            ['alter table downstream_oauth_profiles add unique downstream_oauth_profiles_callback_key_unique', 1],
        ],
        '0001_01_01_000017_create_discovery_profiles' => [
            ['create table discovery_profiles', 1],
            ['alter table discovery_profiles add constraint discovery_profiles_owner_user_id_foreign', 1],
        ],
        '0001_01_01_000018_create_generic_rest_target_configs' => [
            ['create table generic_rest_target_configs', 1],
            ['alter table generic_rest_target_configs add constraint generic_rest_target_configs_target_record_id_foreign', 1],
        ],
        '0001_01_01_000019_record_ssh_job_capture_budget' => [['alter table ssh_command_jobs add capture_limit_bytes', 1]],
        '0001_01_01_000020_record_ssh_job_stop_receipt' => [['alter table ssh_command_jobs add cancel_stop_acknowledged_at', 1]],
        '0001_01_01_000027_add_web_transport_preferences' => [['alter table generic_rest_target_configs add verify_tls', 1]],
        '0001_01_01_000028_add_openapi_timeout_seconds' => [['alter table generic_rest_target_configs add openapi_timeout_seconds', 1]],
        '0001_01_01_000026_support_imported_connection_relays' => [['alter table connection_relays add protocol', 1]],
    ];
}

function fixtureCheckpoint(string $migration, string $boundary): array
{
    $checkpoints = fixtureInterruptions()[$migration] ?? [];
    if ($boundary === 'unmatched' && $checkpoints !== []) {
        // Negative harness: the migration may finish, but the required
        // interruption can never be observed. This is not a success path.
        return ['fixture deliberately unmatched checkpoint', 1];
    }
    requireFixture(ctype_digit($boundary) && isset($checkpoints[(int) $boundary]), 'Unknown migration checkpoint.');

    return $checkpoints[(int) $boundary];
}

function fixtureAssertOwnedDatabase(string $snapshot): void
{
    $data = json_decode(file_get_contents($snapshot), true, 512, JSON_THROW_ON_ERROR);
    foreach ($data['targets'] as $id => $unused) {
        requireFixture(DB::table('targets')->where('id', $id)->where('target_id', 'like', 'qa-pop-%')->exists(),
            'Interrupted migration fixture must own the exact populated test database.');
    }
    requireFixture(count($data['targets']) > 0, 'Missing populated fixture identity.');
}

/** Populate native REST custody, without performing any provider operation. */
function seedRestRecovery(): array
{
    $target = fixtureTarget('qa-pop-rest-static', 'generic_rest', 'disconnected');
    $document = json_encode(['openapi' => '3.1.0', 'info' => ['title' => 'Restore fixture', 'version' => '1'],
        'paths' => ['/items' => ['get' => ['parameters' => [['name' => 'tag', 'in' => 'query',
            'schema' => ['$ref' => '../types.json#/Tag']]], 'responses' => ['200' => ['description' => 'OK']]]]]], JSON_THROW_ON_ERROR);
    $config = GenericRestTargetConfig::query()->create([
        'target_record_id' => $target->id, 'base_url' => 'https://rest.example.test/v1',
        'auth_mode' => 'bearer', 'auth_options' => [], 'binding_id' => fixtureId(),
        'spec_entrypoint' => 'api/openapi.json', 'spec_document' => $document,
        'spec_bundle' => ['api/openapi.json' => $document, 'types.json' => '{"Tag":{"type":"string"}}'],
        'reference_origins' => [], 'probe_path' => '/items',
    ]);
    $vault = app(GenericRestTargetVault::class);
    $bindings = [['mode' => 'bearer', 'secret' => bin2hex(random_bytes(24))],
        ['mode' => 'api_key', 'location' => 'cookie', 'name' => 'fixture', 'secret' => bin2hex(random_bytes(24))]];
    $credential = fixtureCredential($target, GenericRestTargetConfig::PURPOSE, $vault->seal($target, $config, $bindings));
    $evidence = ['static' => $target->id, 'static_credential' => $credential->id,
        'static_config' => $config->catalogRevision(),
        'static_secrets' => hash('sha256', json_encode($vault->open($target, $config, $credential)->secrets(), JSON_THROW_ON_ERROR))];

    $service = fixtureTarget('qa-pop-rest-service', 'generic_rest', 'disconnected');
    $config = GenericRestTargetConfig::query()->create([
        'target_record_id' => $service->id, 'base_url' => 'https://rest.example.test/service',
        'auth_mode' => 'client_credentials', 'auth_options' => [], 'binding_id' => fixtureId(),
        'spec_url' => 'https://docs.example.test/openapi.json', 'reference_origins' => [],
        'document_auth' => ['origin' => 'https://docs.example.test', 'bindings' => [
            ['mode' => 'bearer', 'secret' => bin2hex(random_bytes(24))],
        ]],
    ]);
    $issuer = 'https://provider.example.test/service';
    $binding = hash('sha256', fixtureId());
    $profile = DownstreamOAuthProfile::query()->create([
        'target_record_id' => $service->id, 'revision' => hash('sha256', fixtureId()),
        'callback_key' => DownstreamOAuthClientDocument::callbackKey($service->id, $issuer),
        'binding_id' => $config->binding_id, 'route_hash' => DownstreamOAuthProfile::routeIdentity($service),
        'encrypted_profile' => ['state' => 'ready', 'mode' => 'client_credentials',
            'provider' => ['issuer' => $issuer, 'token_endpoint' => $issuer.'/token',
                'grant_types_supported' => ['client_credentials'], 'token_endpoint_auth_methods_supported' => ['client_secret_basic']],
            'registration' => ['issuer' => $issuer, 'client_id' => 'restore-service',
                'auth_method' => 'client_secret_basic', 'client_secret' => bin2hex(random_bytes(24)), 'assertion_audience' => 'endpoint'],
            'scopes' => ['read'], 'resource_indicator' => null, 'grant_binding' => $binding],
    ]);
    $scope = DownstreamOAuthGrantScope::forTarget($service);
    $tokens = DownstreamOAuthTokens::fromResponse([
        'token_type' => 'Bearer', 'access_token' => bin2hex(random_bytes(24)), 'expires_in' => 3600, 'scope' => 'read',
    ], CarbonImmutable::now(), ['read']);
    $material = ['binding_hash' => $binding, 'tokens' => $tokens->material()];
    $credential = DB::transaction(static function () use ($service, $scope, $material, $config, $tokens, $binding): TargetCredential {
        Target::query()->whereKey($service->id)->lockForUpdate()->firstOrFail();

        return DownstreamOAuthStore::createCredential($scope, DownstreamOAuthMachineGrant::PURPOSE,
            app(DownstreamOAuthVault::class)->seal($scope, $material),
            ['client_id' => 'restore-service', 'resource_url' => $config->base_url,
                'binding_hash' => $binding, ...$tokens->expiryMetadata()]);
    });

    return [...$evidence, 'service' => $service->id, 'service_credential' => $credential->id,
        'service_document' => hash('sha256', json_encode($config->document_auth, JSON_THROW_ON_ERROR)),
        'service_profile' => hash('sha256', json_encode($profile->encrypted_profile, JSON_THROW_ON_ERROR)),
        'service_grant' => hash('sha256', json_encode(app(DownstreamOAuthVault::class)->open($scope, $credential->encrypted_payload), JSON_THROW_ON_ERROR))];
}

function verifyRestRecovery(array $evidence): void
{
    $target = Target::query()->findOrFail($evidence['static']);
    requireFixture($target->target_id === 'qa-pop-rest-static', 'Unexpected REST backup fixture identity.');
    $config = GenericRestTargetConfig::forTarget($target);
    $credential = GenericRestTargetConfig::credential($target);
    requireFixture($config !== null && $credential !== null && $credential->id === $evidence['static_credential']
        && $credential->owner_user_id === null && $config->catalogRevision() === $evidence['static_config'],
        'Restored REST static credential or uploaded document identity changed.');
    $secrets = app(GenericRestTargetVault::class)->open($target, $config, $credential)->secrets();
    requireFixture(hash_equals($evidence['static_secrets'], hash('sha256', json_encode($secrets, JSON_THROW_ON_ERROR))),
        'Restored REST static credentials cannot be opened by the native vault.');
    $graph = app(RestCatalogSource::class)->open($config, null, static function (): void {}, $secrets);
    $page = app(OpenApiOperationCatalog::class)->page($graph->root(), withProjection: true, includeWireMetadata: true, references: $graph);
    requireFixture($page['definition_projections'][0]['complete'] === true
        && ($page['resolved_references']['https://gateway-upload.invalid/types.json#/Tag']['type'] ?? null) === 'string',
        'Restored uploaded REST document/reference graph is unusable.');

    $service = Target::query()->findOrFail($evidence['service']);
    $config = GenericRestTargetConfig::forTarget($service);
    $profile = DownstreamOAuthProfile::forTarget($service);
    requireFixture($service->target_id === 'qa-pop-rest-service' && $config !== null && $profile !== null
        && $profile->matches($service, $config->binding_id)
        && hash_equals($evidence['service_document'], hash('sha256', json_encode($config->document_auth, JSON_THROW_ON_ERROR)))
        && hash_equals($evidence['service_profile'], hash('sha256', json_encode($profile->encrypted_profile, JSON_THROW_ON_ERROR))),
        'Restored REST service provider or separate document credential changed.');
    $scope = DownstreamOAuthGrantScope::forTarget($service);
    $credential = $scope->credentials(DownstreamOAuthMachineGrant::PURPOSE)->sole();
    $material = app(DownstreamOAuthVault::class)->open($scope, $credential->encrypted_payload);
    requireFixture($credential->id === $evidence['service_credential'] && $credential->owner_user_id === null
        && hash_equals($evidence['service_grant'], hash('sha256', json_encode($material, JSON_THROW_ON_ERROR))),
        'Restored service grant cannot be opened by native Target-owned vault.');
    $grant = new DownstreamOAuthGrant($credential, DownstreamOAuthTokens::fromMaterial($material['tokens']), 1, false, false, []);
    app(DownstreamOAuthMachineGrant::class)->assertGrant($service, $profile->encrypted_profile['grant_binding'], $grant, static function (): void {});
    echo "PASS: native REST static, uploaded reference graph, document credential and Target-owned service grant verified without provider dispatch.\n";
}

// Candidate-only recovery evidence: real native encrypted profile/grant
// storage and durable pending claims. No provider call or fabricated remote
// effect; the fixture verifies the exact local state restored from a dump.
if ($mode === 'personal-seed' || $mode === 'personal-verify') {
    requireFixture(Schema::hasTable('downstream_oauth_profiles'), 'Candidate OAuth schema is missing.');
    $purpose = GenericMcpOAuth::PURPOSE;
    $vault = app(DownstreamOAuthVault::class);
    if ($mode === 'personal-seed') {
        $target = fixtureTarget('qa-pop-personal-oauth', 'generic_mcp', 'disconnected');
        $resource = 'https://peer.example.test/mcp';
        $issuer = 'https://provider.example.test/tenant';
        $config = GenericMcpTargetConfig::query()->create([
            'target_record_id' => $target->id, 'endpoint_url' => $resource, 'auth_mode' => 'user_oauth', 'binding_id' => fixtureId(),
        ]);
        $provider = DownstreamOAuthProvider::fromMetadata($issuer, [
            'issuer' => $issuer, 'authorization_endpoint' => $issuer.'/authorize?tenant=fixture',
            'token_endpoint' => $issuer.'/token?tenant=fixture', 'revocation_endpoint' => $issuer.'/revoke',
            'response_types_supported' => ['code'], 'code_challenge_methods_supported' => ['S256'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'token_endpoint_auth_methods_supported' => ['client_secret_basic'],
        ], app(OutboundTargetPolicy::class));
        $key = DownstreamOAuthClientDocument::callbackKey($target->id, $issuer);
        $registration = DownstreamOAuthRegistration::preRegistered($provider, 'fixture-client',
            DownstreamOAuthClientDocument::redirectUri($key), 'client_secret_basic', bin2hex(random_bytes(24)));
        $bindingHash = hash('sha256', fixtureId());
        $profile = DownstreamOAuthProfile::query()->create([
            'target_record_id' => $target->id, 'revision' => hash('sha256', fixtureId()), 'callback_key' => $key,
            'binding_id' => $config->binding_id, 'route_hash' => DownstreamOAuthProfile::routeIdentity($target),
            'encrypted_profile' => [
                'provider' => $provider->material(), 'resource' => $resource, 'scopes' => ['read'],
                'registration' => $registration->material(), 'state' => 'ready', 'grant_binding' => $bindingHash,
                'mode' => 'pre_registered', 'method' => 'client_secret_basic', 'dcr_history' => [], 'dcr_key' => null,
            ],
        ]);
        $evidence = ['target' => $target->id, 'profile_sha256' => hash('sha256', json_encode($profile->encrypted_profile, JSON_THROW_ON_ERROR)), 'users' => []];
        foreach (['refresh', 'revocation'] as $pending) {
            $actor = User::query()->create([
                'name' => 'Recovery fixture '.$pending, 'email' => 'qa-personal-'.$pending.'@example.test',
                'password' => bin2hex(random_bytes(24)), 'role' => 'operator',
                'target_scope_mode' => 'all', 'access_enabled' => true, 'ai_access_enabled' => true,
            ]);
            $scope = DownstreamOAuthGrantScope::forUser($target, $actor);
            $tokens = DownstreamOAuthTokens::fromResponse([
                'token_type' => 'Bearer', 'access_token' => bin2hex(random_bytes(24)),
                'refresh_token' => bin2hex(random_bytes(24)), 'expires_in' => 3600, 'scope' => 'read',
            ], CarbonImmutable::now(), ['read']);
            $material = ['binding_hash' => $bindingHash, 'tokens' => $tokens->material(),
                'refresh_required' => false, 'reconnect_required' => false, 'required_scopes' => ['write'],
                'requested_scopes' => ['read'], 'scope_details_unknown' => true];
            $receipt = DB::transaction(static function () use ($target, $scope, $purpose, $vault, $material, $tokens, $registration, $resource, $bindingHash, $pending): array {
                Target::query()->whereKey($target->id)->lockForUpdate()->firstOrFail();
                $credential = DownstreamOAuthStore::createCredential($scope, $purpose, $vault->seal($scope, $material), [
                    'client_id' => $registration->clientId, 'resource_url' => $resource,
                    'binding_hash' => $bindingHash, ...$tokens->expiryMetadata(),
                ]);
                $flowDigest = null;
                if ($pending === 'refresh') {
                    $context = ['binding_hash' => $bindingHash, 'route' => $target->transportAuthorityFingerprint(),
                        'session' => hash('sha256', 'fixture-session'), 'redirect_uri' => $registration->redirectUri,
                        'verifier' => bin2hex(random_bytes(32)), 'scopes' => ['read', 'write'],
                        'prior_authority' => $credential->authorityFingerprint()];
                    requireFixture(DownstreamOAuthStore::replaceFlow($scope, hash('sha256', random_bytes(32)),
                        $vault->seal($scope, $context), now()->addHour()), 'Cannot seed personal callback state.');
                    requireFixture(DownstreamOAuthStore::claimFlow($scope, $scope->flows()->sole()), 'Cannot seed consumed callback claim.');
                    $flowDigest = hash('sha256', json_encode($vault->open($scope, $scope->flows()->sole()->encrypted_context), JSON_THROW_ON_ERROR));
                    $intent = DownstreamOAuthStore::beginRefresh($scope, $credential, 1, 5);
                } else {
                    $intent = DownstreamOAuthStore::beginRevocation($scope, $credential, 1, 2);
                }

                return ['credential' => $credential->id, 'intent' => $intent, 'flow_sha256' => $flowDigest,
                    'grant_sha256' => hash('sha256', json_encode($vault->open($scope, $credential->encrypted_payload), JSON_THROW_ON_ERROR))];
            });
            $evidence['users'][$pending] = ['id' => $actor->id, ...$receipt];
        }
        $view = DiscoveryProfile::query()->create([
            'name' => 'Recovery discovery view', 'revision' => fixtureId(),
            'owner_user_id' => $evidence['users']['refresh']['id'],
            'selection' => ['mode' => 'selected', 'targets' => [$target->id], 'groups' => [], 'connectors' => ['generic_mcp'], 'query' => 'read'],
            'audience' => null,
        ]);
        $shared = DiscoveryProfile::query()->create([
            'name' => 'Recovery shared view', 'revision' => fixtureId(), 'owner_user_id' => null,
            'selection' => ['mode' => 'all', 'connectors' => ['generic_mcp']],
            'audience' => [$evidence['users']['revocation']['id']],
        ]);
        $evidence['discovery'] = [$view->id, $shared->id];
        $evidence['rest'] = seedRestRecovery();
        requireFixture(file_put_contents($argv[3], json_encode($evidence, JSON_THROW_ON_ERROR), LOCK_EX) !== false, 'Cannot save recovery fixture evidence.');
        requireFixture(chmod($argv[3], 0600), 'Cannot protect recovery fixture evidence.');
        echo 'Seeded two native personal grants, approved provider, consumed callback and pending refresh/revocation claims.
';
        exit(0);
    }
    $evidence = json_decode(file_get_contents($argv[3]), true, 512, JSON_THROW_ON_ERROR);
    verifyRestRecovery($evidence['rest']);
    $target = Target::query()->findOrFail($evidence['target']);
    requireFixture($target->target_id === 'qa-pop-personal-oauth', 'Unexpected recovery fixture Target.');
    $profile = DownstreamOAuthProfile::forTarget($target);
    requireFixture($profile !== null && hash_equals($evidence['profile_sha256'], hash('sha256', json_encode($profile->encrypted_profile, JSON_THROW_ON_ERROR))),
        'Restored provider profile or registration material changed.');
    [$viewId, $sharedId] = $evidence['discovery'];
    $view = DiscoveryProfile::query()->findOrFail($viewId);
    $shared = DiscoveryProfile::query()->findOrFail($sharedId);
    requireFixture($view->owner_user_id === $evidence['users']['refresh']['id']
        && $view->selection['targets'] === [$target->id] && $view->selection['query'] === 'read'
        && $shared->owner_user_id === null && $shared->audience === [$evidence['users']['revocation']['id']],
        'Restored Discovery profile identity, selection or audience changed.');
    $oauth = app(GenericMcpOAuth::class);
    $lifecycle = app(DownstreamOAuthLifecycle::class);
    foreach ($evidence['users'] as $pending => $receipt) {
        $actor = User::query()->findOrFail($receipt['id']);
        $binding = $oauth->binding($target, $actor, static fn (): bool => true);
        $grant = $lifecycle->current($binding);
        requireFixture($grant !== null && $grant->credential->id === $receipt['credential'] && $grant->generation === 1,
            'Restored personal grant identity changed.');
        requireFixture($grant->scopeDetailsUnknown && $grant->requiredScopes === ['write'] && $grant->requestedScopes === ['read'],
            'Restored personal authorization recovery state changed.');
        requireFixture(hash_equals($receipt['grant_sha256'], hash('sha256', json_encode($vault->open($binding->scope, $grant->credential->encrypted_payload), JSON_THROW_ON_ERROR))),
            'Restored personal grant cannot be opened by the native vault.');
        if ($pending === 'refresh') {
            $flow = $binding->scope->flows()->sole();
            requireFixture($flow->consumed_at !== null && hash_equals($receipt['flow_sha256'], hash('sha256', json_encode($vault->open($binding->scope, $flow->encrypted_context), JSON_THROW_ON_ERROR)))
                && $binding->scope->refreshIntents()->sole()->id === $receipt['intent'], 'Restored callback or refresh claim changed.');
        } else {
            requireFixture($binding->scope->revocationIntents()->sole()->id === $receipt['intent'], 'Restored revocation claim changed.');
        }
        requireFixture($oauth->status($target, $actor, static fn (): bool => true)['state'] === ($pending === 'refresh' ? 'refresh_pending' : 'disconnect_pending'),
            'Restored pending state is not recognized.');
        try {
            $lifecycle->ready($binding);
            throw new RuntimeException('Restored uncertain OAuth operation was treated as dispatchable.');
        } catch (OutboundRequestException $exception) {
            requireFixture($exception->reason === ($pending === 'refresh' ? 'oauth_refresh_pending' : 'oauth_disconnect_pending'), 'Restored claim did not fence dispatch.');
        }
    }
    echo 'PASS: native personal OAuth profiles, both grants and pending recovery claims verified without remote replay.
';
    exit(0);
}

if ($mode === 'manifest') {
    echo json_encode(fixtureManifest(), JSON_THROW_ON_ERROR);
    exit(0);
}

if ($mode === 'digest' || $mode === 'schema') {
    echo fixtureDigest($mode === 'schema');
    exit(0);
}

if ($mode === 'observations') {
    echo hash('sha256', json_encode(fixtureRows('target_check_evidence'), JSON_THROW_ON_ERROR));
    exit(0);
}

if ($mode === 'interrupt') {
    fixtureAssertOwnedDatabase($argv[3]);
    $migration = $argv[4];
    [$prefix, $occurrence] = fixtureCheckpoint($migration, $argv[5]);
    requireFixture(! DB::table('migrations')->where('migration', $migration)->exists(), 'Migration already recorded.');
    $seen = 0;
    DB::listen(static function (QueryExecuted $query) use ($prefix, $occurrence, &$seen): void {
        $sql = strtolower(str_replace(chr(96), '', $query->sql));
        if (str_starts_with($sql, $prefix) && ++$seen === $occurrence) {
            echo 'INTERRUPTED after executed SQL: '.$prefix.' #'.$occurrence."\n";
            exit(86);
        }
    });
    $status = Artisan::call('migrate', ['--force' => true, '--path' => 'database/migrations/'.$migration.'.php']);
    requireFixture($status === 0, 'Migration command failed before expected checkpoint: '.$migration.' (exit '.$status.').');
    throw new RuntimeException('Expected interruption did not occur: '.$migration.' / '.$prefix);
}

if ($mode === 'restart' || $mode === 'restart-unmatched') {
    fixtureAssertOwnedDatabase($argv[3]);
    $script = __FILE__;
    $snapshot = json_decode(file_get_contents($argv[3]), true, 512, JSON_THROW_ON_ERROR);
    $applied = DB::table('migrations')->pluck('migration')->all();
    $files = app('migrator')->getMigrationFiles(database_path('migrations'));
    foreach ($files as $migration => $path) {
        if (in_array($migration, $applied, true)) {
            continue;
        }
        foreach (fixtureInterruptions()[$migration] ?? [] as $boundary => [$prefix, $occurrence]) {
            if ($mode === 'restart-unmatched') {
                $boundary = 'unmatched';
                [$prefix, $occurrence] = fixtureCheckpoint($migration, $boundary);
            }
            $before = $migration === '0001_01_01_000004_detach_ssh_login_from_transport' ? fixtureDigest() : null;
            $queued = $migration === '0001_01_01_000007_bind_queued_batches_to_credential_authority'
                ? DB::table('target_batch_items')->whereIn('id', $snapshot['converted'])->pluck('target_binding_hash', 'id')->all() : null;
            $child = new Process([PHP_BINARY, $script, $argv[1], 'interrupt', $argv[3], $migration, (string) $boundary]);
            $child->setTimeout(60);
            $child->run();
            $marker = 'INTERRUPTED after executed SQL: '.$prefix.' #'.$occurrence;
            if ($child->getExitCode() !== 86 || trim($child->getOutput()) !== $marker) {
                fwrite(STDERR, $child->getErrorOutput());
                throw new RuntimeException(
                    'Expected SQL interruption not observed: '.$migration.' / '.$prefix.' (exit '.($child->getExitCode() ?? 'unknown').')',
                );
            }
            requireFixture($mode !== 'restart-unmatched', 'Negative fixture unexpectedly observed an impossible checkpoint.');
            echo $child->getOutput();
            requireFixture(! DB::table('migrations')->where('migration', $migration)->exists(), 'Interrupted migration was falsely recorded.');
            if ($before !== null) {
                requireFixture(fixtureDigest() === $before, 'Uncommitted SSH credential conversion did not roll back exactly.');
            }
            if ($queued !== null) {
                $after = DB::table('target_batch_items')->whereIn('id', array_keys($queued))->pluck('target_binding_hash', 'id')->all();
                requireFixture(count(array_diff_assoc($after, $queued)) === 1,
                    'Expected exactly one committed queued authority conversion before interruption.');
            }
            if ($prefix === 'update targets set last_error_check_kind') {
                $target = DB::table('targets')->where('target_id', 'qa-pop-wp-metadata-error')->sole();
                requireFixture($target->last_error_check_kind === null
                    && ! DB::table('target_check_evidence')->where('target_record_id', $target->id)->exists(),
                    'Uncommitted WordPress observation and lifecycle provenance must roll back together.');
            }
        }
        if ($mode === 'restart-unmatched') {
            continue;
        }
        // Resume through the normal installed Artisan entrypoint, not
        // direct calls to up(). This also works when a newer baseline has
        // already recorded part or all of these historical migrations.
        $resume = new Process([PHP_BINARY, 'artisan', 'migrate', '--force', '--no-interaction', '--path=database/migrations/'.$migration.'.php']);
        $resume->setTimeout(60);
        $resume->mustRun();
        requireFixture(DB::table('migrations')->where('migration', $migration)->count() === 1,
            'Resumed migration was not recorded exactly once: '.$migration);
        echo 'PASS: resumed '.$migration."\n";
    }
    if ($mode === 'restart-unmatched') {
        // Future release windows may have no applicable historical
        // checkpoints. This is distinct from a successful interruption.
        fwrite(STDOUT, "SKIP: no pending migration interruption checkpoints.\n");
        exit(77);
    }
    requireFixture(array_keys($files) === DB::table('migrations')->orderBy('migration')->pluck('migration')->all(),
        'Migration ledger incomplete after restart.');
    if (Schema::hasTable('target_check_evidence')) {
        requireFixture(collect(Schema::getForeignKeys('target_check_evidence'))->contains(
            static fn (array $key): bool => $key['columns'] === ['target_record_id']
                && $key['foreign_table'] === 'targets' && $key['foreign_columns'] === ['id']
                && $key['on_delete'] === 'cascade',
        ), 'Resumed check-evidence table lost its Target cascade foreign key.');
        DB::transaction(static function (): void {
            $target = fixtureTarget('qa-pop-restart-cascade', 'ssh_direct', 'connected');
            DB::table('target_check_evidence')->insert(['target_record_id' => $target->id, 'kind' => 'ssh_login']);
            DB::table('targets')->where('id', $target->id)->delete();
            requireFixture(! DB::table('target_check_evidence')->where('target_record_id', $target->id)->exists(),
                'Native Target deletion did not cascade after migration restart.');
        });
    }
    echo "PASS: all pending migrations resumed with exact ledger identities.\n";
    exit(0);
}

$legacy = Schema::hasColumn('ssh_direct_target_configs', 'route_mode');
$scopedOAuth = Schema::hasColumn('target_credentials', 'owner_user_id');
$epoch = $legacy ? 'relay_binding_revision' : 'transport_revision';
$tables = ['wp_ai_bridge_target_configs', 'wp_ai_bridge_credential_metadata', 'wp_ai_bridge_refresh_intents',
    'wp_ai_bridge_revocation_intents', 'wp_ai_bridge_oauth_flows', 'arvan_api_target_configs',
    'connection_relays', 'ssh_reverse_gateway_settings', 'ssh_reverse_managed_retired_ports',
    'target_batches', 'operational_settings', 'oauth_authorizations', 'oauth_access_tokens', 'oauth_refresh_tokens',
    'target_groups', 'target_group_targets', 'target_group_users', 'user_target_access'];
if ($argv[2] === 'seed') {
    $owner = (int) DB::table('users')->where('email', 'gateway-qa-owner@example.test')->value('id');
    requireFixture($owner > 0, 'Installed fixture Owner is missing.');
    $pin = 'ssh-ed25519 '.base64_encode(pack('N', 11).'ssh-ed25519'.pack('N', 32).str_repeat('a', 32));
    $relay = fixtureId();
    fixtureInsert('connection_relays', ['id' => $relay, 'relay_id' => 'qa-pop-relay',
        'display_name' => 'QA Relay', 'control_host' => 'relay.example.test', 'control_port' => 22,
        'control_user' => 'fixture', 'control_host_key' => $pin, 'local_socks_port' => 18421, 'enabled' => true]);
    $registration = ConnectionRelay::query()->findOrFail($relay);
    $onboarding = app(ConnectionRelayOnboarding::class);
    $onboarding->prepare($registration);
    $registration->refresh();
    requireFixture(is_string($registration->login_public_key) && $registration->login_public_key !== ''
        && is_string($registration->login_private_key_encrypted) && $registration->login_private_key_encrypted !== '',
        'Native Relay onboarding identity was not persisted.');
    // The exact public registration and ciphertext are already in rows.
    // Retain only a digest of the opened private identity, not the key.
    $relayIdentity = ['id' => $relay, 'private_key_sha256' => hash('sha256', $onboarding->privateKey($registration))];

    // Persist representative active provider configuration, without
    // provisioning a host, publishing keys or contacting a provider.
    SshManagedReverseGateway::query()->create([
        'id' => 1, 'enabled' => true, 'publication_pending' => false,
        'control_host' => 'reverse.example.test', 'control_port' => 7770,
        'control_user' => 'mcp-reverse', 'control_host_key' => $pin, 'revision' => 5,
    ]);
    requireFixture(SshManagedReverseGateway::active(), 'Managed Reverse provider fixture is not configured and enabled.');
    echo "Seeded native Relay onboarding identity and active Managed Reverse provider settings.\n";
    $targets = [];
    $converted = [];
    foreach (['direct', 'relay', 'reverse', 'managed'] as $index => $kind) {
        $reverse = in_array($kind, ['reverse', 'managed'], true);
        $route = ['reverse_listener_port' => $reverse ? 18430 + $index : null,
            'reverse_tunnel_identity' => $reverse ? 'qa-'.$kind : null];
        $target = fixtureTarget('qa-pop-'.$kind, 'ssh_direct', 'connected', [
            $epoch => $index, 'relay_record_id' => $kind === 'relay' ? $relay : null,
            'last_tested_at' => now(), 'connected_at' => now(), ...($legacy ? [] : $route),
        ]);
        $config = SshTargetConfig::query()->create(['target_record_id' => $target->id, 'host' => 'ssh.example.test',
            'port' => 22, 'username' => 'fixture', 'auth_method' => 'password', 'pinned_host_key' => $pin,
            'binding_revision' => $index, ...($legacy ? ['route_mode' => $reverse ? 'reverse' : 'direct', ...$route] : [])]);
        $credential = fixtureCredential($target, 'ssh_auth',
            app(SshTargetVault::class)->seal($target, $config, 'fixture-'.$kind, null));
        $targets[$target->id] = ['route' => $route, 'epoch' => $index, 'config_id' => $config->id,
            'credential_id' => $credential->id, 'secret' => fixtureOpen($target, $credential)];
        if ($kind === 'managed') {
            fixtureInsert('ssh_reverse_managed_enrollments', ['id' => fixtureId(), 'target_id' => $target->target_id,
                'target_record_id' => $target->id, 'listener_port' => $route['reverse_listener_port'],
                'tunnel_identity' => $route['reverse_tunnel_identity'], 'control_public_key' => $pin,
                'control_key_hash' => hash('sha256', $pin), 'login_public_key' => $legacy ? $pin : '',
                'state' => 'active', 'activated_at' => now()]);
        }
        $binding = app(TargetBatchBinding::class)->hash($target);
        requireFixture(is_string($binding), 'SSH fixture binding missing.');
        $converted[] = fixtureBatch($target, $owner, 'queued', $binding, true);
        fixtureBatch($target, $owner, 'queued', $binding, false);
        fixtureBatch($target, $owner, 'dispatching', $binding, true);
        fixtureBatch($target, $owner, 'completed', $binding, true);
        fixtureInsert('ssh_command_jobs', ['id' => fixtureId(), 'target_record_id' => $target->id,
            'user_id' => $owner, 'client_identity_hash' => hash('sha256', 'fixture'), 'request_id' => (string) Str::uuid(),
            'script_digest' => hash('sha256', 'fixture job'), 'target_binding_hash' => SshTargetBinding::hash($target, $config),
            'status' => 'launch_unknown', 'unit_mode' => 'user', 'runtime_seconds' => 60,
            'preparing_expires_at' => now()->addMinutes(2), 'reconcile_grace_seconds' => 600,
            'admission_expires_at' => now()->addMinutes(15), 'expires_at' => now()->addDay(),
            'original_user_id' => $owner, 'original_target_record_id' => $target->id, 'original_target_id' => $target->target_id,
            'original_host' => $config->host, 'original_port' => $config->port, 'original_os_username' => $config->username,
            'original_auth_method' => $config->auth_method, 'original_host_key_digest' => hash('sha256', $pin)]);
    }
    DB::table('ssh_reverse_managed_retired_ports')->insert(['listener_port' => 18499, 'target_id' => 'qa-retired', 'retired_at' => now()]);
    $wordpressKinds = ['ready', 'refresh', 'revoke', 'flow'];
    if (! Schema::hasTable('target_check_evidence')) {
        $wordpressKinds[] = 'metadata-error';
    }
    foreach ($wordpressKinds as $kind) {
        $metadataError = $kind === 'metadata-error';
        $failedAt = now()->subMinute();
        $target = fixtureTarget('qa-pop-wp-'.$kind, 'wp_ai_bridge',
            $metadataError ? 'error' : ($kind === 'flow' ? 'pending' : 'connected'),
            $metadataError ? [
                'last_error_code' => 'metadata_unreachable', 'last_failure_code' => 'metadata_unreachable',
                'last_failure_at' => $failedAt, 'last_tested_at' => $failedAt,
            ] : []);
        $base = 'https://'.$kind.'.example.test';
        $resource = $base.'/mcp';
        $client = 'https://gateway.example.test/client.json';
        fixtureInsert('wp_ai_bridge_target_configs', ['id' => fixtureId(), 'target_record_id' => $target->id,
            'base_url' => $base, 'base_url_hash' => hash('sha256', $base), 'mcp_resource_url' => $resource,
            'oauth_issuer_url' => $base, 'oauth_authorization_url' => $base.'/authorize',
            'oauth_token_url' => $base.'/token', 'oauth_revocation_url' => $base.'/revoke',
            'metadata_checked_at' => $metadataError ? now()->subMinutes(2) : now(), 'metadata_reachable' => ! $metadataError]);
        if ($metadataError) {
            continue;
        }
        $vault = app(WpAiBridgeTargetVault::class);
        $expires = now()->addHour();
        if ($kind === 'flow') {
            $state = hash('sha256', 'fixture-flow');
            fixtureInsert('wp_ai_bridge_oauth_flows', ['id' => fixtureId(), 'target_record_id' => $target->id,
                'state_hash' => $state, 'expires_at' => $expires, 'encrypted_context' => $vault->sealFlow($target, $state,
                    ['client_id' => $client, 'redirect_uri' => 'https://gateway.example.test/callback', 'resource_url' => $resource,
                        'issuer_url' => $base, 'token_url' => $base.'/token', 'revocation_url' => $base.'/revoke',
                        'code_verifier' => 'fixture-code-verifier'], $expires->getTimestamp())]);

            continue;
        }
        $credential = fixtureCredential($target, 'wordpress_oauth',
            $vault->sealCredential($target, $client, $resource, 'access-'.$kind, 'refresh-'.$kind, $expires, ['mcp']),
            $kind === 'revoke' ? 1 : 0);
        DB::table(fixtureOAuthTable('wp_ai_bridge_credential_metadata'))->insert(['credential_id' => $credential->id,
            'client_id' => $client, 'resource_url' => $resource,
            'binding_hash' => hash('sha256', $target->id."\0".$target->target_id."\0".$client."\0".$resource),
            'access_expires_at' => $expires, 'refresh_expires_at' => now()->addDay(),
            'refresh_due_at' => now()->addMinutes(30), 'generation' => 7]);
        $targets[$target->id] = ['credential_id' => $credential->id, 'secret' => fixtureOpen($target, $credential),
            'revision' => $kind === 'revoke' ? 1 : 0];
        if ($kind === 'refresh') {
            fixtureInsert('wp_ai_bridge_refresh_intents', ['id' => fixtureId(), 'target_record_id' => $target->id,
                'credential_id' => $credential->id, 'generation' => 7, 'attempts' => 1]);
        } elseif ($kind === 'revoke') {
            fixtureInsert('wp_ai_bridge_revocation_intents', ['id' => fixtureId(), 'target_record_id' => $target->id,
                'kind' => 'disconnect', 'phase' => 'legacy_unknown', 'credential_id' => $credential->id, 'generation' => 7]);
        } else {
            $binding = app(TargetBatchBinding::class)->hash($target);
            requireFixture(is_string($binding), 'WordPress fixture binding missing.');
            $converted[] = fixtureBatch($target, $owner, 'queued', $binding, true);
            fixtureBatch($target, $owner, 'completed', $binding, true);
        }
    }
    $arvan = fixtureTarget('qa-pop-arvan', 'arvancloud', 'connected', ['last_tested_at' => now()]);
    $config = ArvanApiTargetConfig::query()->create(['target_record_id' => $arvan->id,
        'base_url' => 'https://arvan.example.test', 'probe_path' => '/probe']);
    $credential = fixtureCredential($arvan, 'arvan_api_key', app(ArvanApiTargetVault::class)->seal($arvan, $config, 'fixture-arvan'));
    $targets[$arvan->id] = ['credential_id' => $credential->id, 'secret' => fixtureOpen($arvan, $credential)];
    $operator = (int) DB::table('users')->where('email', 'gateway-qa-operator@example.test')->value('id');
    requireFixture($operator > 0, 'Fixture Operator is missing.');
    $group = fixtureId();
    fixtureInsert('target_groups', ['id' => $group, 'name' => 'QA populated group']);
    fixtureInsert('target_group_users', ['target_group_id' => $group, 'user_id' => $operator]);
    fixtureInsert('target_group_targets', ['target_group_id' => $group, 'target_record_id' => $arvan->id]);
    fixtureInsert('user_target_access', ['user_id' => $operator, 'target_record_id' => $arvan->id, 'allowed' => false]);
    $denials = [
        'user_permission_denials' => ['user_id' => $operator],
        'user_target_permission_denials' => ['user_id' => $operator, 'target_record_id' => $arvan->id],
        'target_group_permission_denials' => ['target_group_id' => $group],
    ];
    foreach ($denials as $table => $identity) {
        foreach ($legacy ? ['targets.update'] : ['targets.update', 'targets.configure', 'targets.operations.manage'] as $permission) {
            DB::table($table)->insertOrIgnore(['created_at' => now(), 'updated_at' => now(), ...$identity, 'permission' => $permission]);
        }
    }
    $authorization = DB::table('oauth_authorizations')->where('client_id', 'qa-client')->sole();
    $access = fixtureId();
    $identity = ['authorization_id' => $authorization->id, 'client_id' => $authorization->client_id,
        'user_id' => $owner, 'resource' => $authorization->resource];
    fixtureInsert('oauth_access_tokens', ['id' => $access, ...$identity, 'scopes' => '[]', 'expires_at' => now()->addHour()]);
    fixtureInsert('oauth_refresh_tokens', ['id' => fixtureId(), 'access_token_id' => $access, ...$identity, 'expires_at' => now()->addDay()]);
    DB::table('operational_settings')->where('id', 1)->update([
        'ssh_command_max_kib' => 512, 'batch_dispatch_turn' => 19,
        'overrides' => json_encode(['wp_response_kib' => 128], JSON_THROW_ON_ERROR),
    ]);

    $data = ['legacy' => $legacy, 'scoped_oauth' => $scopedOAuth, 'relay' => $relayIdentity, 'targets' => $targets,
        'converted' => $converted, 'denials' => $denials, 'rows' => []];
    foreach ([...$tables, 'targets', 'ssh_direct_target_configs', 'target_credentials', 'ssh_reverse_managed_enrollments',
        'target_batch_items', 'ssh_command_jobs'] as $table) {
        $data['rows'][$table] = fixtureRows($table);
    }
    requireFixture(file_put_contents($argv[3], json_encode($data, JSON_THROW_ON_ERROR), LOCK_EX) !== false, 'Could not save populated fixture.');
    requireFixture(chmod($argv[3], 0600), 'Could not protect populated fixture.');
    echo "Seeded native SSH, Relay/Reverse, WordPress OAuth, Arvan and retained execution fixtures.\n";
    exit(0);
}

$data = json_decode(file_get_contents($argv[3]), true, 512, JSON_THROW_ON_ERROR);
$upgrade = $data['legacy'] && ! $legacy;
$oauthOwnershipUpgrade = ! ($data['scoped_oauth'] ?? false) && $scopedOAuth;
$registration = ConnectionRelay::query()->findOrFail($data['relay']['id']);
requireFixture(hash_equals($data['relay']['private_key_sha256'],
    hash('sha256', app(ConnectionRelayOnboarding::class)->privateKey($registration))),
    'Native Relay private identity changed.');
requireFixture(SshManagedReverseGateway::active(), 'Managed Reverse provider lost active configuration.');
foreach ($data['targets'] as $id => $expected) {
    $target = Target::query()->findOrFail($id);
    $credential = TargetCredential::query()->findOrFail($expected['credential_id']);
    requireFixture(json_encode(fixtureOpen($target, $credential), JSON_THROW_ON_ERROR) === json_encode($expected['secret'], JSON_THROW_ON_ERROR),
        'Native credential recovery failed.');
    if (isset($expected['route'])) {
        $config = SshTargetConfig::query()->findOrFail($expected['config_id']);
        foreach ($expected['route'] as $field => $value) {
            requireFixture(($legacy ? $config->$field : $target->$field) === $value, 'Transport identity changed.');
        }
        requireFixture((int) $target->$epoch === $expected['epoch'], 'Transport generation changed.');
    }
    if (Schema::hasColumn('target_credentials', 'authority_revision')) {
        requireFixture((int) $credential->authority_revision === ($expected['revision'] ?? 0), 'Credential authority changed unexpectedly.');
    }
}
foreach ($data['rows'] as $table => $before) {
    $after = fixtureRows($table);
    if ($table === 'wp_ai_bridge_refresh_intents' && $before !== [] && ! array_key_exists('wp_operation_id', $before[0])
        && Schema::hasColumn('downstream_oauth_refresh_intents', 'wp_operation_id')) {
        // A legacy intent must never gain identified recovery authority or fabricated scan evidence.
        foreach ($after as &$intent) {
            foreach (['wp_operation_id', 'wp_checked_at'] as $column) {
                requireFixture(array_key_exists($column, $intent) && $intent[$column] === null,
                    'An existing WordPress refresh acquired unexpected recovery state.');
                unset($intent[$column]);
            }
        }
        unset($intent);
    }
    if ($table === 'oauth_access_tokens' && $before !== [] && ! array_key_exists('personal_label', $before[0])
        && Schema::hasColumn('oauth_access_tokens', 'personal_label')) {
        // Preserve every legacy row and field. No existing OAuth access
        // token may become a user-managed personal token on upgrade.
        foreach ($after as &$accessToken) {
            requireFixture(array_key_exists('personal_label', $accessToken) && $accessToken['personal_label'] === null,
                'An existing OAuth access token acquired a personal label.');
            unset($accessToken['personal_label']);
        }
        unset($accessToken);
    }
    if ($table === 'ssh_command_jobs' && $before !== [] && ! array_key_exists('capture_limit_bytes', $before[0])
        && Schema::hasColumn('ssh_command_jobs', 'capture_limit_bytes')) {
        // The only permitted new persisted value is the exact historical
        // capture budget. Compare every preexisting column and row below.
        foreach ($after as &$job) {
            requireFixture(isset($job['capture_limit_bytes']) && (int) $job['capture_limit_bytes'] === 1048576,
                'Legacy SSH Job capture budget was not preserved.');
            unset($job['capture_limit_bytes']);
        }
        unset($job);
    }
    if ($table === 'ssh_command_jobs' && $before !== [] && ! array_key_exists('cancel_stop_acknowledged_at', $before[0])
        && Schema::hasColumn('ssh_command_jobs', 'cancel_stop_acknowledged_at')) {
        foreach ($after as &$job) {
            requireFixture(array_key_exists('cancel_stop_acknowledged_at', $job) && $job['cancel_stop_acknowledged_at'] === null,
                'Legacy SSH Job must not acquire invented stop evidence.');
            unset($job['cancel_stop_acknowledged_at']);
        }
        unset($job);
    }
    if ($table === 'connection_relays' && $before !== [] && ! array_key_exists('protocol', $before[0])
        && Schema::hasColumn('connection_relays', 'protocol')) {
        foreach ($after as &$relayRow) {
            foreach (['protocol', 'generation', 'configuration_encrypted', 'via_relay_id', 'via_generation'] as $column) {
                requireFixture(array_key_exists($column, $relayRow) && $relayRow[$column] === null,
                    'An existing SSH Relay must not acquire an imported configuration.');
                unset($relayRow[$column]);
            }
        }
        unset($relayRow);
    }
    if (in_array($table, ['generic_rest_target_configs', 'arvan_api_target_configs'], true)
        && $before !== [] && ! array_key_exists('openapi_timeout_seconds', $before[0])
        && Schema::hasColumn($table, 'openapi_timeout_seconds')) {
        foreach ($after as &$configRow) {
            requireFixture(array_key_exists('openapi_timeout_seconds', $configRow) && $configRow['openapi_timeout_seconds'] === null,
                'Existing web Target must inherit the default OpenAPI timeout.');
            unset($configRow['openapi_timeout_seconds']);
        }
        unset($configRow);
    }
    $tlsColumns = match ($table) {
        'wp_ai_bridge_target_configs', 'generic_mcp_target_configs' => ['verify_tls'],
        'arvan_api_target_configs', 'generic_rest_target_configs' => ['verify_tls', 'spec_verify_tls'],
        default => [],
    };
    foreach ($tlsColumns as $column) {
        if ($before === [] || array_key_exists($column, $before[0]) || ! Schema::hasColumn($table, $column)) {
            continue;
        }
        foreach ($after as &$configRow) {
            requireFixture((string) ($configRow[$column] ?? '') === '1',
                'Existing web Target must retain certificate verification: '.$table.'.'.$column);
            unset($configRow[$column]);
        }
        unset($configRow);
    }
    // The migration may translate exact queued admissions and SSH envelope
    // bindings, but never dispatched evidence, identities or protocol intents.
    $project = static function (array $rows) use ($table, $upgrade, $oauthOwnershipUpgrade, $data): array {
        foreach ($rows as &$row) {
            if ($oauthOwnershipUpgrade && in_array($table, ['target_credentials', 'wp_ai_bridge_oauth_flows',
                'wp_ai_bridge_refresh_intents', 'wp_ai_bridge_revocation_intents'], true)) {
                requireFixture(($row['owner_user_id'] ?? null) === null && (int) ($row['owner_slot'] ?? 0) === 0,
                    'A preexisting Target-owned grant was reassigned.');
                unset($row['owner_user_id'], $row['owner_slot']);
            }
            if ($upgrade) {
                if ($table === 'targets') {
                    $row['transport_revision'] = $row['transport_revision'] ?? $row['relay_binding_revision'];
                    unset($row['relay_binding_revision'], $row['reverse_listener_port'], $row['reverse_tunnel_identity'], $row['last_error_check_kind']);
                } elseif ($table === 'ssh_direct_target_configs') {
                    unset($row['route_mode'], $row['reverse_listener_port'], $row['reverse_tunnel_identity']);
                } elseif ($table === 'target_credentials') {
                    unset($row['authority_revision']);
                    if ($row['purpose'] === 'ssh_auth' && ($data['targets'][$row['target_record_id']]['epoch'] ?? 0) > 0) {
                        unset($row['encrypted_payload'], $row['updated_at']);
                    }
                } elseif ($table === 'ssh_reverse_managed_enrollments') {
                    unset($row['login_public_key']);
                } elseif ($table === 'target_batch_items') {
                    unset($row['effect_admitted'], $row['late_observation_ciphertext']);
                    if (in_array($row['id'], $data['converted'], true)) {
                        unset($row['target_binding_hash']);
                    }
                } elseif ($table === 'ssh_command_jobs') {
                    unset($row['original_peer_fingerprint'], $row['launch_admitted'], $row['launch_observation_ciphertext']);
                }
            }
            ksort($row);
        }
        unset($row);
        usort($rows, static fn ($a, $b) => strcmp(json_encode($a, JSON_THROW_ON_ERROR), json_encode($b, JSON_THROW_ON_ERROR)));

        return $rows;
    };
    requireFixture($project($before) === $project($after), 'Unexpected persisted mutation in '.$table.'.');
}
foreach ($data['denials'] as $table => $identity) {
    foreach ($legacy ? ['targets.update'] : ['targets.update', 'targets.configure', 'targets.operations.manage'] as $permission) {
        requireFixture(DB::table($table)->where($identity)->where('permission', $permission)->exists(), 'Explicit deny scope lost: '.$table);
    }
}
foreach (DB::table(fixtureOAuthTable('wp_ai_bridge_oauth_flows'))->get() as $flow) {
    requireFixture(app(WpAiBridgeTargetVault::class)->openFlow(Target::query()->findOrFail($flow->target_record_id), $flow)['code_verifier']
        === 'fixture-code-verifier', 'Pending OAuth flow could not be opened.');
}
if ($upgrade) {
    foreach ($data['converted'] as $id) {
        $item = DB::table('target_batch_items')->where('id', $id)->sole();
        $target = Target::query()->findOrFail($item->target_record_id);
        requireFixture($item->target_binding_hash === app(TargetBatchBinding::class)->hash($target), 'Exact queued admission was not translated.');
    }
    requireFixture(DB::table('ssh_reverse_managed_enrollments')->where('target_id', 'qa-pop-managed')->value('login_public_key') === '',
        'Verified managed enrollment kept obsolete bootstrap authority.');
    requireFixture(! DB::table('target_batch_items')->whereNotNull('effect_admitted')->exists()
        && ! DB::table('ssh_command_jobs')->whereNotNull('launch_admitted')->exists()
        && ! DB::table('target_batch_items')->whereNotNull('late_observation_ciphertext')->exists()
        && ! DB::table('ssh_command_jobs')->whereNotNull('original_peer_fingerprint')->exists()
        && ! DB::table('ssh_command_jobs')->whereNotNull('launch_observation_ciphertext')->exists(), 'Legacy dispatch evidence was invented.');
    requireFixture(DB::table('target_check_evidence')->where('kind', 'ssh_login')->count() === 4,
        'Recorded SSH check evidence was not imported exactly.');
    $metadataError = DB::table('targets')->where('target_id', 'qa-pop-wp-metadata-error')->sole();
    $observation = DB::table('target_check_evidence')->where('target_record_id', $metadataError->id)
        ->where('kind', 'wordpress_metadata')->sole();
    requireFixture($metadataError->last_error_check_kind === 'wordpress_metadata'
        && $observation->error_code === 'metadata_unreachable'
        && Carbon::parse($observation->observed_at)->equalTo(Carbon::parse($metadataError->last_tested_at)),
        'Metadata-only error provenance or observation was lost.');
}
echo "Verified exact Relay registration/ciphertext and native private identity, plus active Managed Reverse provider settings.\n";
echo "Verified populated installed identities, native secrets, protocol intents and retained journals.\n";
exit(0);
