<?php

declare(strict_types=1);

use App\Application\Targets\RestOAuthAccess;
use App\Application\Targets\TargetTransportBinding;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetAdapter;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetConfig;
use App\Infrastructure\Connectors\GenericRest\GenericRestOAuth;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetAdapter;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetConfig;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Infrastructure\OAuth\DownstreamOAuthMachineGrant;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Models\User;
use GuzzleHttp\Client as RestHttp;
use Illuminate\Support\Facades\DB;
use Mcp\Client as RestMcp;
use Mcp\Client\Transport\HttpTransport as RestMcpTransport;

require __DIR__.'/rest-peer.php';

/** Native registered targets and an independently connected SDK in the owned fixture. */
function qualifyInstalledRest(string $root, array $state, string $mode): array
{
    $check = static function (bool $ok, string $message): void {
        if (! $ok) {
            throw new RuntimeException($message);
        }
    };
    $check(in_array($mode, ['direct', 'relay', 'offline', 'recovered', 'restore'], true), 'Unknown installed REST stage.');
    $events = static fn (): array => installedRestEvents($root);
    $count = static fn (string $event): int => count(array_keys($events(), $event, true));
    $channels = static function () use ($root): int {
        $path = $root.'/secrets/relay-client-debug.log';

        return is_file($path) ? substr_count((string) file_get_contents($path), 'dynamic request: socks5 host 11.22.33.48 port 443') : 0;
    };
    $before = $events();
    $channelStart = $channels();
    $adapter = app(GenericRestTargetAdapter::class);
    $transport = app(TargetTransportBinding::class);
    $oauth = app(GenericRestOAuth::class);
    $owner = User::query()->findOrFail($state['owner_id']);
    $staticId = 'mixed-rest-static';
    $serviceId = 'mixed-rest-service';
    if ($mode === 'direct') {
        $static = $adapter->register([
            'target_id' => $staticId, 'display_name' => 'Installed REST static',
            'rest_base_url' => 'https://11.22.33.48/rest/api', 'rest_auth_mode' => 'bearer',
            'rest_auth_secret' => installedRestSecret($root, 'api'),
            'rest_extra_auth' => [['mode' => 'api_key', 'location' => 'cookie', 'name' => 'fixture_auth', 'secret' => installedRestSecret($root, 'cookie')]],
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://11.22.33.48/rest/spec.json',
            'rest_doc_auth_mode' => 'bearer', 'rest_doc_auth_secret' => installedRestSecret($root, 'document'),
            'rest_probe_path' => '/health',
        ], $owner);
        $service = $adapter->register([
            'target_id' => $serviceId, 'display_name' => 'Installed REST service',
            'rest_base_url' => 'https://11.22.33.48/rest/service', 'rest_auth_mode' => 'client_credentials',
            'rest_spec_source' => 'url', 'rest_spec_url' => 'https://11.22.33.48/rest/service/openapi.json',
            'rest_doc_auth_mode' => 'api_credentials', 'rest_probe_path' => '/health',
        ], $owner);
        // The existing restricted operator can read this one static fixture,
        // but cannot write or access the service fixture.
        DB::table('user_target_access')->insert(['user_id' => $state['operator_id'], 'target_record_id' => $static->id, 'allowed' => true]);
        DB::table('user_target_permission_denials')->insert(['user_id' => $state['operator_id'],
            'target_record_id' => $static->id, 'permission' => 'rest.api.write']);
    } else {
        $static = Target::query()->where('target_id', $staticId)->sole();
        $service = Target::query()->where('target_id', $serviceId)->sole();
    }

    $http = new RestHttp(['verify' => $root.'/secrets/tls.crt', 'proxy' => '', 'timeout' => 30, 'http_errors' => false]);
    $connect = static function (string $token) use ($http): RestMcp {
        $client = RestMcp::builder()->setClientInfo('installed-rest-sdk', '1.0.0')->setMaxRetries(0)
            ->setInitTimeout(8)->setRequestTimeout(30)->build();
        $client->connect(new RestMcpTransport(endpoint: 'https://11.22.33.45/mcp',
            headers: ['Authorization' => 'Bearer '.$token], httpClient: $http));

        return $client;
    };
    $client = $connect($state['owner_token']);
    $call = static fn (string $tool, array $args): array => $client->callTool($tool, $args)->structuredContent ?? [];
    $invoke = static fn (string $target, string $method, string $path, array $args = []): array => $call('rest-api-request',
        ['target_id' => $target, 'method' => $method, 'path' => $path, ...$args]);
    $health = static fn (string $target): array => $invoke($target, 'GET', '/health');
    $assertHealth = static function (string $target, string $field) use ($health, $check): void {
        $result = $health($target);
        $check(($result['ok'] ?? false) && ($result['http_status'] ?? null) === 200
            && ($result['data'][$field] ?? null) === true, 'Installed REST health request failed: '.($result['error']['code'] ?? 'unexpected projection'));
    };

    try {
        $names = array_map(static fn ($tool) => $tool->name, $client->listTools()->tools);
        $check(in_array('rest-api-request', $names, true), 'REST executor missing from live SDK catalog.');
        if ($mode === 'offline') {
            $errors = [];
            foreach ([$staticId, $serviceId] as $id) {
                $result = $health($id);
                $code = $result['error']['code'] ?? null;
                // An enabled, unchanged Relay with a stopped listener is a
                // shared HTTP transport network failure, not an SSH route error.
                $check(($result['ok'] ?? true) === false && $code === 'network_failure'
                    && ($result['outcome'] ?? null) === 'failed' && $events() === $before,
                    'Offline REST route returned unexpected result for '.$id.': '.($code ?? 'none'));
                $errors[$id] = $code;
            }
            $page = $call('capabilities-discover', ['view' => 'operations', 'target_id' => $staticId]);
            $check(($page['ok'] ?? false) && ($page['coverage_complete'] ?? true) === false && ($page['items'] ?? null) === [],
                'Offline REST catalog reported false coverage.');
            $check($events() === $before, 'Offline REST route contacted peer or fell back to Direct.');

            return ['offline_no_dispatch_or_fallback' => true, 'route_errors' => $errors,
                'personal_oauth' => qualifyInstalledRestPersonal($root, $state, $owner, $client, $connect, $check, $channels, $mode)];
        }
        if ($mode === 'recovered') {
            $assertHealth($staticId, 'healthy');
            $assertHealth($serviceId, 'service');
            $check($channels() - $channelStart === 2 && count($events()) - count($before) === 2,
                'Recovered REST route did not use the selected native SOCKS channel for each request.');

            return ['recovered_cached_grant' => true, 'selected_relay_channels' => 2,
                'personal_oauth' => qualifyInstalledRestPersonal($root, $state, $owner, $client, $connect, $check, $channels, $mode)];
        }
        if ($mode === 'restore') {
            $check($transport->change($static, $transport->revision($static), null)
                && $transport->change($service, $transport->revision($service), null), 'REST explicit Direct restore failed.');
            $checkpoint = $events();
            $result = $health($serviceId);
            $check(($result['ok'] ?? true) === false && ($result['error']['code'] ?? '') === 'oauth_provider_required'
                && $events() === $checkpoint, 'Old service grant survived route restoration.');
            $assertHealth($staticId, 'healthy');
            $check($channels() === $channelStart, 'Explicit Direct unexpectedly used Relay.');

            return ['explicit_direct' => true, 'old_service_profile_fenced' => true,
                'personal_oauth' => qualifyInstalledRestPersonal($root, $state, $owner, $client, $connect, $check, $channels, $mode)];
        }
        if ($mode === 'relay') {
            $credential = GenericRestTargetConfig::credential($static)?->dispatchFingerprint();
            $check($transport->change($static, $transport->revision($static), 'mixed-native-relay')
                && $transport->change($service, $transport->revision($service), 'mixed-native-relay'), 'REST selected Relay binding failed.');
            $static->refresh();
            $service->refresh();
            $check($static->transportKind() === 'relay' && $service->transportKind() === 'relay'
                && GenericRestTargetConfig::credential($static)?->dispatchFingerprint() === $credential,
                'REST route did not preserve static credential identity.');
            $checkpoint = $events();
            $stale = $health($serviceId);
            $check(($stale['ok'] ?? true) === false && ($stale['error']['code'] ?? '') === 'oauth_provider_required'
                && $events() === $checkpoint, 'Stale Direct OAuth service profile dispatched on Relay.');
        }

        $issuer = 'https://11.22.33.48/rest/issuer';
        $authorize = static fn (): bool => true;
        $previousProfile = DownstreamOAuthProfile::forTarget($service);
        $metadata = $oauth->discover($service, $authorize, $issuer);
        $oauth->configure($service, $authorize, $oauth->revision($service), $issuer, $metadata, 'fixture-rest',
            'client_secret_basic', $mode === 'direct' ? installedRestSecret($root, 'service') : null, ['read'], null);
        if ($mode === 'relay') {
            $approved = DownstreamOAuthProfile::forTarget($service);
            $check($previousProfile !== null && $approved !== null
                && $previousProfile->route_hash === '' && $approved->route_hash !== ''
                && $approved->callback_key === $previousProfile->callback_key
                && $approved->revision !== $previousProfile->revision,
                'Service provider reapproval did not retain registration identity.');
        }

        $tokenCount = $count('token');
        foreach ([$static, $service] as $target) {
            $reach = $adapter->checkReachability($target);
            $check(str_contains($reach->statusMessage, 'HTTP 401'), 'Unauthenticated HEAD did not omit all credentials.');
            $adapter->test($target);
        }
        $assertHealth($staticId, 'healthy');
        $assertHealth($serviceId, 'service');
        $check($count('token') === $tokenCount + 1, 'Service token was not cached across real probe and SDK call.');
        $grant = DownstreamOAuthGrantScope::forTarget($service)->credentials(DownstreamOAuthMachineGrant::PURPOSE)->sole();
        $check($grant->owner_user_id === null, 'Service token was stored as a personal grant.');

        $spec = $call('capabilities-discover', ['view' => 'operations', 'target_id' => $staticId]);
        $check(($spec['ok'] ?? false) && ($spec['coverage_complete'] ?? false)
            && count($spec['items'] ?? []) === 3, 'Real registered OpenAPI discovery failed.');
        $item = $spec['items'][0];
        $detail = $call('capability-detail', ['target_id' => $staticId, 'identity' => $item['identity']]);
        $check(($detail['ok'] ?? false) && ($detail['definition_projection']['complete'] ?? false)
            && ($detail['invocation']['tool'] ?? '') === 'rest-api-request'
            && ($detail['operation']['path'] ?? '') === '/items/{id}'
            && ($detail['resolved_references']['https://11.22.33.48/rest/types.json#/Tag']['type'] ?? '') === 'string',
            'Actual OpenAPI external reference or executable definition is missing.');
        $response = $invoke($staticId, 'GET', '/items/{id}', ['parameters' => [
            'path' => ['id' => 'item-1'], 'query' => ['tag' => ['alpha', 'beta'], 'active' => true],
        ]]);
        $check(($response['ok'] ?? false) && ($response['data_format'] ?? '') === 'json'
            && ($response['data']['query'] ?? '') === 'tag=alpha&tag=beta&active=true'
            && ($response['data']['safe']['count'] ?? null) === 2
            && array_key_exists('echo', $response['data']) && $response['data']['echo'] === null
            && ($response['projection']['complete'] ?? true) === false
            && ($response['projection']['body_redacted'] ?? false)
            && ! str_contains(json_encode($response, JSON_THROW_ON_ERROR), installedRestSecret($root, 'api')),
            'Actual SDK spec serialization or loss-aware JSON projection failed.');

        $media = $call('capability-detail', ['target_id' => $staticId,
            'identity' => ['kind' => 'http', 'method' => 'POST', 'path' => '/media']]);
        $check(($media['definition_projection']['complete'] ?? false) && isset($media['invocation'])
            && ($media['operation']['request_body']['content']['application/json']['schema']['type'] ?? '') === 'object'
            && isset($media['resolved_references']['https://11.22.33.48/rest/types.json#/Media'])
            && isset($media['resolved_references']['https://11.22.33.48/rest/types.json#/Payload']),
            'Actual media type reference chain is incomplete.');
        $partial = $call('capability-detail', ['target_id' => $staticId,
            'identity' => ['kind' => 'http', 'method' => 'POST', 'path' => '/missing-media']]);
        $check(($partial['ok'] ?? false) && ($partial['definition_projection']['complete'] ?? true) === false
            && ! isset($partial['invocation']), 'Missing media type incorrectly advertised an executable definition.');
        $content = $invoke($staticId, 'POST', '/media', ['parameters' => ['query' => ['filter' => ['value' => 'fixture']]],
            'body_json' => '{"value":"fixture"}']);
        $check(($content['ok'] ?? false) && ($content['http_status'] ?? null) === 200
            && ($content['projection']['complete'] ?? false)
            && ($content['data']['query_sha256'] ?? '') === hash('sha256', 'filter=%7B%22value%22%3A%22fixture%22%7D')
            && ($content['data']['body_sha256'] ?? '') === hash('sha256', '{"value":"fixture"}'),
            'Actual referenced media parameter/body wire differs (status/format: '.($content['http_status'] ?? 'none').'/'.($content['data_format'] ?? 'none').').');

        // A provider may replace its registered document without any Gateway
        // source/configuration change. Qualify the Swagger 2 default too.
        $swaggerSwitch = $root.'/peer/rest-swagger-document';
        touch($swaggerSwitch);
        try {
            $swagger = $invoke($staticId, 'GET', '/items/{id}', ['parameters' => [
                'path' => ['id' => 'item-1'], 'query' => ['tag' => ['alpha', 'beta']],
            ]]);
            $check(($swagger['ok'] ?? false) && ($swagger['data']['query'] ?? '') === 'tag=alpha,beta',
                'Actual Swagger array default was not csv.');
        } finally {
            unlink($swaggerSwitch);
        }
        $numbers = $invoke($staticId, 'GET', '/numbers');
        $check(($numbers['ok'] ?? false) && ($numbers['data_format'] ?? '') === 'text'
            && ($numbers['projection']['complete'] ?? false)
            && ($numbers['data'] ?? '') === '{"id":9223372036854775808,"amount":9007199254740993.0,"safe":true}',
            'Actual SDK lost exact numeric JSON text.');
        $mutations = $count('api POST /numbers');
        $numericMutation = $invoke($staticId, 'POST', '/numbers');
        $check(($numericMutation['ok'] ?? false) && ($numericMutation['outcome'] ?? '') === 'completed'
            && ($numericMutation['http_status'] ?? null) === 201 && ($numericMutation['data_format'] ?? '') === 'json'
            && ($numericMutation['data']['amount'] ?? '') === '9007199254740993.0'
            && ($numericMutation['data']['safe'] ?? false) && array_key_exists('echo', $numericMutation['data'])
            && $numericMutation['data']['echo'] === null && ($numericMutation['projection']['complete'] ?? true) === false
            && ($numericMutation['projection']['numeric_values_as_strings'] ?? false)
            && ! str_contains(json_encode($numericMutation, JSON_THROW_ON_ERROR), installedRestSecret($root, 'api'))
            && $count('api POST /numbers') === $mutations + 1, 'Actual numeric/redacted mutation lost outcome, digits or custody.');

        $bytes = "\x00\xff".str_repeat('fixture-binary', 32);
        $binary = $invoke($staticId, 'POST', '/binary', ['body_base64' => base64_encode($bytes), 'content_type' => 'application/octet-stream']);
        $check(($binary['ok'] ?? false) && ($binary['data_format'] ?? '') === 'base64'
            && ($binary['data'] ?? '') === base64_encode($bytes), 'Actual REST binary bytes changed.');
        $form = $invoke($staticId, 'POST', '/form', ['form_pairs' => [
            ['name' => 'tag', 'value' => 'a'], ['name' => 'tag', 'value' => 'b'], ['name' => 'enabled', 'value' => true],
        ]]);
        $check(($form['ok'] ?? false) && ($form['data']['wire'] ?? '') === 'tag=a&tag=b&enabled=true',
            'Actual REST form ordering or repeated values changed.');

        $serviceCatalog = static function () use ($call, $invoke, $serviceId, $check): void {
            $catalog = $call('capabilities-discover', ['view' => 'operations', 'target_id' => $serviceId]);
            $check(($catalog['ok'] ?? false) && ($catalog['coverage_complete'] ?? false)
                && count($catalog['items'] ?? []) === 1, 'Actual service OpenAPI catalog failed.');
            $result = $invoke($serviceId, 'GET', '/health', ['parameters' => ['query' => ['probe' => 'fixture']]]);
            $check(($result['ok'] ?? false) && ($result['data']['service'] ?? false),
                'Actual service definition-assisted read failed.');
        };
        if ($mode === 'direct') {
            $serviceCatalog();
            $check($count('token') === $tokenCount + 1, 'Service catalog did not use the current grant.');
        }
        $rejections = $count('service POST /reject');
        $denied = $invoke($serviceId, 'POST', '/reject');
        $check(($denied['ok'] ?? true) === false && ($denied['outcome'] ?? '') === 'unknown'
            && ($denied['retry_safe'] ?? true) === false
            && $count('service POST /reject') === $rejections + 1 && $count('token') === $tokenCount + 1,
            'Rejected mutation was replayed or misrepresented.');
        if ($mode === 'direct') {
            $serviceCatalog();
        }
        $assertHealth($serviceId, 'service');
        $check($count('token') === $tokenCount + 2, 'Explicit service recovery did not obtain a new token.');

        if ($mode === 'direct') {
            $operator = $connect($state['operator_token']);
            try {
                $operatorCall = static fn (string $target, string $method, string $path): array => $operator->callTool('rest-api-request',
                    ['target_id' => $target, 'method' => $method, 'path' => $path])->structuredContent ?? [];
                $ok = $operatorCall($staticId, 'GET', '/health');
                $check(($ok['ok'] ?? false) && ($ok['data']['healthy'] ?? false), 'Scoped operator could not use permitted REST read.');
                $checkpoint = $events();
                $write = $operatorCall($staticId, 'POST', '/form');
                $hidden = $operatorCall($serviceId, 'GET', '/health');
                $check(($write['ok'] ?? true) === false && ($hidden['ok'] ?? true) === false && $events() === $checkpoint,
                    'Scoped REST operator denial dispatched to peer.');
            } finally {
                $operator->disconnect();
            }
        }
        $catalogReuse = $mode === 'direct'
            ? qualifyInstalledRestCatalogReuse($root, $static, $owner, $adapter, $call, $invoke, $check)
            : null;
        $arvanReuse = $mode === 'direct' ? qualifyInstalledArvanEdit($root, $owner, $check) : null;
        $wireRequests = count($events()) - count($before);
        $observedChannels = $channels() - $channelStart;
        $check($wireRequests > 0 && $observedChannels === ($mode === 'relay' ? $wireRequests : 0),
            'Actual REST peer requests did not match selected native route evidence.');

        // The personal provider has a separate event ledger. Compare static
        // and service request/channel counts before exercising that provider.
        $personal = qualifyInstalledRestPersonal($root, $state, $owner, $client, $connect, $check, $channels, $mode);

        return ['route' => $mode, 'catalog_reference' => true, 'ordered_query_and_form' => true,
            'json_targeted_redaction' => true, 'swagger_default_csv' => true, 'media_type_reference_and_partial' => true,
            'numeric_exact_text_and_redacted_mutation' => true, 'binary_bytes' => strlen($bytes), 'binary_sha256' => hash('sha256', $bytes),
            'target_owned_oauth_cached_and_reacquired' => true, 'mutation_no_replay' => true,
            'api_document_owner_reuse' => $catalogReuse,
            'arvan_compatible_edit' => $arvanReuse,
            'service_document_grant_reuse_and_recovery' => $mode === 'direct',
            'service_registration_reapproved_without_reentry' => $mode === 'relay',
            'scoped_operator_checked' => $mode === 'direct', 'personal_oauth' => $personal, 'gateway_peer_https_requests' => $wireRequests,
            'observed_peer_socks_channels' => $observedChannels];
    } finally {
        $client->disconnect();
    }
}

/** Verify a normal read-only Arvan probe on the existing synthetic HTTPS peer. */
function qualifyInstalledArvanEdit(string $root, User $owner, Closure $check): array
{
    $adapter = app(ArvanApiTargetAdapter::class);
    $authorize = static fn (): bool => $owner->fresh()?->access_enabled === true;
    $input = ['api_base_url' => 'https://11.22.33.48/rest/arvan/v1', 'api_probe_path' => '/health'];
    $target = $adapter->register([
        ...$input, 'target_id' => 'mixed-arvan-edit', 'display_name' => 'Disposable Arvan edit',
        'api_key' => installedRestSecret($root, 'arvan'),
    ], $owner, $authorize);
    $credential = static fn (): TargetCredential => $target->credentials()->targetOwned()->sole();
    try {
        $adapter->test($target, $authorize);
        $target->refresh();
        $check($target->getRawOriginal('connection_state') === 'connected', 'Initial Arvan fixture authentication failed.');
        $before = $credential();
        $next = 'https://11.22.33.48/rest/arvan/v2';
        $adapter->updateConfiguration($target, [
            ...$input, 'api_base_url' => $next, 'configuration_revision' => $adapter->configurationRevision($target),
            'reuse_saved_credential' => 'yes',
        ], $authorize, $owner);
        $target->refresh();
        $current = $credential();
        $config = ArvanApiTargetConfig::query()->where('target_record_id', $target->getKey())->sole();
        $check($config?->base_url === $next && $current->getKey() === $before->getKey()
            && $current->authority_revision === $before->authority_revision + 1
            && $target->getRawOriginal('connection_state') === 'disconnected',
            'Arvan fixture edit did not preserve record identity and reset verification.');
        $adapter->test($target, $authorize);
        $check($target->fresh()->getRawOriginal('connection_state') === 'connected',
            'Edited Arvan fixture did not authenticate.');

        return ['compatible_edit_verified' => true, 'same_credential_record' => true, 'fresh_probe' => true];
    } finally {
        // Remove only the record created by this disposable fixture stage.
        $target->delete();
    }
}

/** Normal read-only catalog operations on the same disposable API binding. */
function qualifyInstalledRestCatalogReuse(string $root, Target $target, User $owner, GenericRestTargetAdapter $adapter,
    Closure $call, Closure $invoke, Closure $check): array
{
    $config = GenericRestTargetConfig::forTarget($target);
    $original = GenericRestTargetConfig::credential($target);
    $check($config !== null && $original !== null, 'Static catalog fixture is missing.');
    $input = [
        'rest_base_url' => $config->base_url, 'rest_auth_mode' => $config->auth_mode,
        'rest_probe_path' => $config->probe_path, 'rest_spec_source' => 'url',
        'rest_spec_url' => $config->base_url.'/openapi.json', 'rest_doc_auth_mode' => 'api_credentials',
    ];
    $authorize = static fn (): bool => $owner->fresh()?->access_enabled === true;
    $save = static function (array $edit) use ($adapter, $target, $owner, $authorize): void {
        $target->refresh();
        $adapter->updateConfiguration($target, [...$edit, 'configuration_revision' => $adapter->configurationRevision($target)],
            $authorize, $owner);
        $target->refresh();
    };
    $verify = static function () use ($target, $call, $invoke, $check): void {
        $catalog = $call('capabilities-discover', ['view' => 'operations', 'target_id' => $target->target_id]);
        $check(($catalog['ok'] ?? false) && ($catalog['coverage_complete'] ?? false)
            && count($catalog['items'] ?? []) === 1, 'Actual same-origin OpenAPI discovery failed.');
        $detail = $call('capability-detail', ['target_id' => $target->target_id, 'identity' => $catalog['items'][0]['identity']]);
        $check(($detail['ok'] ?? false) && ($detail['definition_projection']['complete'] ?? false)
            && ($detail['resolved_references']['https://11.22.33.48/rest/catalog-types.json#/Tag']['type'] ?? '') === 'string',
            'Actual public schema reference failed.');
        $result = $invoke($target->target_id, 'GET', '/items/{id}', ['parameters' => [
            'path' => ['id' => 'item-1'], 'query' => ['tag' => ['alpha', 'beta']],
        ]]);
        $check(($result['ok'] ?? false) && ($result['http_status'] ?? null) === 200
            && ($result['data']['query'] ?? '') === 'tag=alpha&tag=beta'
            && ($result['data']['safe']['count'] ?? null) === 2
            && array_key_exists('echo', $result['data']) && $result['data']['echo'] === null,
            'Actual same-origin definition-assisted read failed.');
    };
    $save($input);
    $reuse = GenericRestTargetConfig::forTarget($target);
    $retained = GenericRestTargetConfig::credential($target);
    $check($reuse?->usesApiDocumentAuth() === true && count($reuse->document_auth) === 2
        && $retained?->dispatchFingerprint() === $original->dispatchFingerprint(),
        'Selecting the catalog owner changed the stored API material.');
    $verify();

    // The fixture server switches to its independently derived next value.
    // No credential bytes or provider response bodies enter the receipt.
    $marker = $root.'/peer/rest-api-rotated';
    $documentHeader = $root.'/peer/rest-document-header';
    $check(! is_file($marker) && ! is_file($documentHeader), 'Fixture edit marker already exists.');
    try {
        $save([...$input, 'rest_auth_secret' => installedRestSecret($root, 'api-rotated')]);
        $check(touch($marker), 'Fixture rotation marker could not be created.');
        $rotated = GenericRestTargetConfig::credential($target);
        $check($rotated?->getKey() === $original->getKey()
            && $rotated->dispatchFingerprint() !== $original->dispatchFingerprint()
            && GenericRestTargetConfig::forTarget($target)?->catalogRevision() === $reuse->catalogRevision(),
            'API rotation did not preserve the document owner and single credential record.');
        $adapter->test($target, $authorize);
        $verify();
        $save([...$input, 'rest_spec_url' => 'https://11.22.33.48/rest/public/openapi.json', 'rest_doc_auth_mode' => 'none']);
        $verify();

        // The independent document keeps the same URL and value when its
        // fixture provider changes only the accepted header name.
        $document = [...$input, 'rest_spec_url' => $config->spec_url, 'rest_doc_auth_mode' => 'api_key',
            'rest_doc_key_location' => 'header', 'rest_doc_key_name' => 'X-Fixture-Document'];
        $save([...$document, 'rest_doc_auth_secret' => installedRestSecret($root, 'document')]);
        $check(file_put_contents($documentHeader, 'initial', LOCK_EX) !== false, 'Fixture header marker could not be written.');
        $verifyIndependent = static function () use ($target, $call, $invoke, $check): void {
            $detail = $call('capability-detail', ['target_id' => $target->target_id,
                'identity' => ['kind' => 'http', 'method' => 'GET', 'path' => '/items/{id}']]);
            $check(($detail['ok'] ?? false) && ($detail['definition_projection']['complete'] ?? false),
                'Independent document definition was unavailable.');
            $result = $invoke($target->target_id, 'GET', '/items/{id}', ['parameters' => [
                'path' => ['id' => 'item-1'], 'query' => ['tag' => ['alpha', 'beta']],
            ]]);
            $check(($result['ok'] ?? false) && ($result['data']['query'] ?? '') === 'tag=alpha&tag=beta',
                'Independent document definition-assisted read failed.');
        };
        $verifyIndependent();
        $beforeHeader = GenericRestTargetConfig::forTarget($target)?->catalogRevision();
        $save([...$document, 'rest_doc_key_name' => 'X-Fixture-Document-Updated', 'rest_doc_reuse_saved_credential' => 'yes']);
        $check(file_put_contents($documentHeader, 'updated', LOCK_EX) !== false, 'Fixture header marker could not be updated.');
        $current = GenericRestTargetConfig::forTarget($target);
        $check($current?->spec_url === $config->spec_url && $current->catalogRevision() !== $beforeHeader
            && GenericRestTargetConfig::credential($target)?->dispatchFingerprint() === $rotated->dispatchFingerprint(),
            'Independent document edit changed unrelated API authority.');
        $verifyIndependent();

        // Restore the original independent document source and synthetic API
        // value for the remaining unchanged installed-mixed fixture stages.
        $save([...$input, 'rest_spec_url' => $config->spec_url, 'rest_doc_auth_mode' => 'bearer',
            'rest_doc_auth_secret' => installedRestSecret($root, 'document'),
            'rest_auth_secret' => installedRestSecret($root, 'api')]);
    } finally {
        foreach ([$marker, $documentHeader] as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }
    }
    $adapter->test($target, $authorize);
    $catalog = $call('capabilities-discover', ['view' => 'operations', 'target_id' => $target->target_id]);
    $check(($catalog['ok'] ?? false) && ($catalog['coverage_complete'] ?? false) && count($catalog['items'] ?? []) === 3,
        'Independent document authentication did not recover.');

    return ['same_binding_catalog_and_read' => true, 'current_owner_rotation' => true,
        'public_reference_without_authentication' => true, 'public_document' => true,
        'independent_document_header_edit_verified' => true, 'independent_document_restored' => true];
}

/** Reuse the independent personal OAuth provider and existing second actor. */
function qualifyInstalledRestPersonal(string $root, array $state, User $owner, RestMcp $ownerClient, Closure $connect, Closure $check, Closure $channels, string $mode): array
{
    $id = 'mixed-rest-personal';
    $resource = 'https://11.22.33.48/personal/rest';
    $issuer = 'https://11.22.33.48/issuer/rest';
    $other = User::query()->findOrFail($state['personal_actor_id']);
    $transport = app(TargetTransportBinding::class);
    if ($mode === 'direct') {
        $target = app(GenericRestTargetAdapter::class)->register(['target_id' => $id, 'display_name' => 'Installed REST personal',
            'rest_base_url' => $resource, 'rest_auth_mode' => 'user_oauth', 'rest_probe_path' => '/health'], $owner);
        DB::table('user_target_access')->insert(['user_id' => $other->id, 'target_record_id' => $target->id, 'allowed' => true]);
    } else {
        $target = Target::query()->where('target_id', $id)->sole();
    }
    $oauth = app(GenericRestOAuth::class);
    $guard = static fn (User $actor): Closure => app(RestOAuthAccess::class)->guard($actor, $target);
    $secret = installedRestSecret($root, 'personal-client');
    $registration = ['client_id' => 'fixture-rest-personal', 'secret' => $secret,
        'redirect' => DownstreamOAuthClientDocument::redirectUri(DownstreamOAuthClientDocument::callbackKey($target->id, $issuer))];
    $configure = static function () use ($root, $target, $guard, $owner, $oauth, $issuer, $registration, $secret, $resource, $mode, $check): void {
        $path = $root.'/peer/rest-registration.json';
        if ($mode === 'direct') {
            $check(file_put_contents($path, json_encode($registration, JSON_THROW_ON_ERROR), LOCK_EX) !== false
                && chmod($path, 0600), 'Initial personal REST provider registration failed.');
        }
        $registered = is_file($path) ? hash_file('sha256', $path) : false;
        $check(is_string($registered), 'Personal REST provider registration missing.');
        $previous = DownstreamOAuthProfile::forTarget($target);
        $metadata = $oauth->discover($target, $guard($owner), $issuer);
        $oauth->configure($target, $guard($owner), $oauth->revision($target), $issuer, $metadata, $registration['client_id'],
            'client_secret_post', $mode === 'direct' ? $secret : null, ['read'], $resource);
        if ($mode !== 'direct') {
            $current = DownstreamOAuthProfile::forTarget($target);
            $check($previous !== null && $current !== null && $previous->route_hash === ''
                && $current->route_hash !== '' && $current->callback_key === $previous->callback_key
                && $current->revision !== $previous->revision && hash_file('sha256', $path) === $registered,
                'Personal REST route reapproval did not retain provider registration.');
        }
    };
    $http = new RestHttp(['verify' => $root.'/secrets/tls.crt', 'proxy' => '', 'timeout' => 30, 'http_errors' => false, 'allow_redirects' => false]);
    $events = static function () use ($root): array {
        $path = $root.'/peer/personal-events';

        return is_file($path) ? (file($path, FILE_IGNORE_NEW_LINES) ?: []) : [];
    };
    $count = static fn (string $event): int => count(array_keys($events(), 'rest '.$event, true));
    $invoke = static fn (RestMcp $client): array => $client->callTool('rest-api-request',
        ['target_id' => $id, 'method' => 'GET', 'path' => '/health'])->structuredContent ?? [];
    $link = static function (User $actor, string $account) use ($target, $oauth, $guard, $http, $check): void {
        $session = bin2hex(random_bytes(20));
        $url = $oauth->link($target->fresh(), $actor, $guard($actor), $session);
        $response = $http->get($url, ['headers' => ['Cookie' => 'fixture_account='.$account]]);
        $check($response->getStatusCode() === 302, 'Independent REST OAuth consent failed.');
        $callback = $response->getHeaderLine('Location');
        $redirect = explode('?', $callback, 2)[0];
        parse_str((string) parse_url($callback, PHP_URL_QUERY), $parameters);
        $check(isset($parameters['state'], $parameters['code'], $parameters['iss']), 'REST provider callback incomplete.');
        app(DownstreamOAuthLifecycle::class)->complete($oauth->binding($target->fresh(), $actor, $guard($actor), true),
            $parameters['state'], $session, $redirect, $parameters['code'], $parameters['iss'], null);
    };
    $otherClient = $connect($state['personal_actor_token']);
    try {
        $checkpoint = $events();
        $channelStart = $channels();
        if ($mode === 'offline') {
            $unlinked = $invoke($ownerClient);
            $denied = $invoke($otherClient);
            $check(($unlinked['error']['code'] ?? '') === 'oauth_link_required'
                && ($denied['ok'] ?? true) === false && ($denied['error']['code'] ?? '') === 'network_failure'
                && $events() === $checkpoint, 'Offline personal REST route dispatched or fell back.');

            return ['linked_peer_offline_no_dispatch_or_fallback' => true, 'unlinked_actor_denied' => true];
        }
        if ($mode === 'recovered') {
            $unlinked = $invoke($ownerClient);
            $check(($unlinked['error']['code'] ?? '') === 'oauth_link_required' && $events() === $checkpoint,
                'Recovered Relay inherited the disconnected personal grant.');
            $check(($invoke($otherClient)['data']['account'] ?? '') === 'beta'
                && count($events()) === count($checkpoint) + 1 && $channels() - $channelStart === 1,
                'Recovered personal REST did not use the selected native Relay.');

            return ['linked_actor_recovered' => true, 'unlinked_actor_denied' => true, 'selected_relay_channels' => 1];
        }
        if (in_array($mode, ['relay', 'restore'], true)) {
            $check($transport->change($target, $transport->revision($target), $mode === 'relay' ? 'mixed-native-relay' : null),
                'Personal REST route change failed.');
            $target->refresh();
            foreach ([$ownerClient, $otherClient] as $actorClient) {
                $stale = $invoke($actorClient);
                $check(($stale['error']['code'] ?? '') === 'oauth_provider_required' && $events() === $checkpoint,
                    'Old personal REST provider profile survived route change.');
            }
        }
        $configure();
        $check(array_slice($events(), count($checkpoint)) === ['rest issuer_metadata']
            && $channels() - $channelStart === ($mode === 'relay' ? 1 : 0),
            'Personal REST provider discovery did not follow the selected route.');
        $checkpoint = $events();
        foreach ([$ownerClient, $otherClient] as $actorClient) {
            $unlinked = $invoke($actorClient);
            $check(($unlinked['error']['code'] ?? '') === 'oauth_link_required' && $events() === $checkpoint,
                'Prior personal REST grant survived provider/route reconfiguration.');
        }
        if ($mode === 'restore') {
            $check($channels() === $channelStart, 'Restored personal REST Direct used Relay.');

            return ['explicit_direct' => true, 'old_profile_and_both_grants_fenced' => true, 'registration_reapproved_without_reentry' => true];
        }

        // Count provider events separately from browser consent. The token
        // event counts each actual HTTP exchange once, unlike grant subevents.
        $before = $events();
        $beforeChannels = $channels();
        $link($owner, 'alpha');
        $checkpoint = $events();
        $unlinked = $invoke($otherClient);
        $check(($unlinked['error']['code'] ?? '') === 'oauth_link_required' && $events() === $checkpoint,
            'Unlinked REST account inherited another user grant.');
        $link($other, 'beta');
        $check(($invoke($ownerClient)['data']['account'] ?? '') === 'alpha'
            && ($invoke($otherClient)['data']['account'] ?? '') === 'beta', 'Personal REST accounts were not isolated.');
        // Change only the owned fixture's access state. These are real
        // subsequent SDK calls using the already linked accounts.
        $access = DB::table('user_target_access')->where('user_id', $other->id)->where('target_record_id', $target->id);
        $checkpoint = $events();
        $check($access->update(['allowed' => false]) === 1, 'Personal fixture access rule missing.');
        try {
            $denied = $invoke($otherClient);
            $check(($denied['error']['code'] ?? '') === 'target_not_found' && $events() === $checkpoint,
                'Revoked personal Target access dispatched with a retained grant.');
            $check(($invoke($ownerClient)['data']['account'] ?? '') === 'alpha', 'Other actor lost access after scoped denial.');
        } finally {
            $access->update(['allowed' => true]);
        }
        $check(($invoke($otherClient)['data']['account'] ?? '') === 'beta', 'Restored Target access lost the retained personal grant.');
        $target->forceFill(['operations_paused' => true])->save();
        try {
            $checkpoint = $events();
            foreach ([$ownerClient, $otherClient] as $actorClient) {
                $paused = $invoke($actorClient);
                $check(($paused['error']['code'] ?? '') === 'target_paused' && $events() === $checkpoint,
                    'Paused personal REST dispatched to the peer.');
            }
        } finally {
            $target->forceFill(['operations_paused' => false])->save();
        }
        $check(($invoke($otherClient)['data']['account'] ?? '') === 'beta', 'Resuming personal REST lost a valid account.');

        $short = $root.'/peer/rest-short-alpha';
        touch($short);
        try {
            $link($owner, 'alpha');
        } finally {
            unlink($short);
        }
        sleep(2);
        $refresh = $count('refresh_token alpha');
        $check(($invoke($ownerClient)['data']['account'] ?? '') === 'alpha' && $count('refresh_token alpha') === $refresh + 1,
            'Expired personal REST grant was not rotated exactly once.');
        $revocations = $count('revoke');
        $check($oauth->disconnect($target->fresh(), $owner, $guard($owner)) === 'revoked'
            && $count('revoke') === $revocations + 2, 'Personal REST provider revocation failed.');
        $checkpoint = $events();
        $unlinked = $invoke($ownerClient);
        $check(($unlinked['error']['code'] ?? '') === 'oauth_link_required' && $events() === $checkpoint
            && ($invoke($otherClient)['data']['account'] ?? '') === 'beta',
            'Personal REST disconnect affected another user or allowed dispatch.');

        $wire = count(array_filter(array_slice($events(), count($before)),
            static fn (string $line): bool => preg_match('~^rest (token|revoke|rest (alpha|beta)|invalid_token)$~D', $line) === 1));
        $observed = $channels() - $beforeChannels;
        $check($wire > 0 && $observed === ($mode === 'relay' ? $wire : 0),
            'Personal REST peer wire events did not match selected route channels.');
        $check($target->fresh()->transportKind() === $mode, 'Wrong persisted personal REST route.');

        return ['route' => $mode, 'real_pkce_code_exchange' => true, 'two_actor_isolation' => true, 'actual_expiry_refresh' => true,
            'provider_revocation' => true, 'unlinked_no_dispatch' => true, 'old_profile_fenced' => $mode === 'relay',
            'registration_reapproved_without_reentry' => $mode === 'relay',
            'target_access_deny_and_restore' => true, 'pause_and_resume' => true, 'provider_discovery_selected_route' => true,
            'gateway_peer_https_requests' => $wire + 1, 'observed_peer_socks_channels' => $observed + ($mode === 'relay' ? 1 : 0)];
    } finally {
        $otherClient->disconnect();
    }
}
