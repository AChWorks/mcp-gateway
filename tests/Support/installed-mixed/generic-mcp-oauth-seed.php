<?php

declare(strict_types=1);

use App\Application\Access\UserAccessManager;
use App\Application\Targets\GenericMcpOAuthAccess;
use App\Application\Targets\TargetTransportBinding;
use App\Domain\Targets\Target;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpOAuth;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetAdapter;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Models\User;
use GuzzleHttp\Client as PersonalHttp;
use Illuminate\Support\Facades\DB;
use Mcp\Client as PersonalMcpClient;
use Mcp\Client\Transport\HttpTransport as PersonalMcpTransport;

/** Real-wire extension to the installed mixed runner; never loaded in runtime. */
final class InstalledPersonalOAuthQualification
{
    private const PROFILES = [
        'cimd' => ['cimd', 'none'],
        'dcr' => ['dcr', 'client_secret_basic'],
        'manual' => ['pre_registered', 'client_secret_post'],
        'jwt' => ['cimd', 'private_key_jwt'],
    ];

    public function __construct(private string $root, private array $state) {}

    public function run(string $mode, Closure $save, Closure $mint): array
    {
        $oauth = app(GenericMcpOAuth::class);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $transport = app(TargetTransportBinding::class);
        $adapter = app(GenericMcpTargetAdapter::class);
        $owner = User::query()->findOrFail($this->state['owner_id']);
        if ($mode === 'refresh-worker') {
            $target = Target::query()->where('target_id', 'mixed-personal-cimd')->sole();
            try {
                $lifecycle->ready($oauth->binding($target, $owner, $this->guard($owner, $target)));

                return ['outcome' => 'refreshed'];
            } catch (OutboundRequestException $exception) {
                return ['outcome' => $exception->reason];
            }
        }
        self::check(in_array($mode, ['direct', 'relay', 'offline', 'recovered', 'restore'], true), 'Unknown personal acceptance stage.');
        if ($mode === 'direct') {
            $other = app(UserAccessManager::class)->create([
                'name' => 'Installed personal OAuth operator', 'email' => 'mixed-personal@example.invalid',
                'password' => bin2hex(random_bytes(32)), 'role' => 'operator', 'target_scope_mode' => 'selected',
                'access_enabled' => true, 'ai_access_enabled' => true,
            ], [], reviewedGenericMcp: true);
            $this->state['personal_actor_id'] = $other->getKey();
            $this->state['personal_actor_token'] = $mint((int) $other->getKey(), 'https://mixed-sdk.example.test/allowed', true);
            $save($this->state);
        } else {
            $other = User::query()->findOrFail($this->state['personal_actor_id']);
        }
        $actors = ['alpha' => $owner, 'beta' => $other];
        $tokens = ['alpha' => $this->state['owner_token'], 'alpha-second-client' => $this->state['capacity_token'], 'beta' => $this->state['personal_actor_token']];
        $result = [];

        foreach (self::PROFILES as $profile => [$registration, $method]) {
            $targetId = 'mixed-personal-'.$profile;
            $resource = 'https://11.22.33.48/personal/'.$profile;
            if ($mode === 'direct') {
                $target = $adapter->register(['target_id' => $targetId, 'display_name' => 'Disposable personal '.$profile,
                    'mcp_endpoint_url' => $resource, 'mcp_auth_mode' => 'user_oauth']);
                DB::table('user_target_access')->insert(['user_id' => $other->getKey(),
                    'target_record_id' => $target->getKey(), 'allowed' => true]);
            } else {
                $target = Target::query()->where('target_id', $targetId)->sole();
            }
            $guard = $this->guard($owner, $target);
            if ($mode === 'offline') {
                $before = $this->events();
                $denied = $this->invoke($tokens['alpha'], $targetId);
                self::check(($denied['ok'] ?? true) === false && ($denied['outcome'] ?? '') === 'not_executed'
                    && $this->events() === $before, 'Offline personal Relay dispatched or fell back.');
                $result[$profile] = ['selected_route_unavailable_no_dispatch' => true];

                continue;
            }
            if ($mode === 'recovered') {
                $this->checkActors($targetId, $tokens);
                $result[$profile] = ['recovered_selected_relay' => true];

                continue;
            }
            if ($mode === 'restore') {
                self::check($transport->change($target, $transport->revision($target), null), 'Personal explicit Direct restore failed.');
                $target->refresh();
                $candidate = $oauth->discover($target, $guard);
                $this->approve($target, $guard, $candidate, $profile, $registration, $method);
                foreach ($actors as $actor) {
                    $binding = $oauth->binding($target->fresh(), $actor, $this->guard($actor, $target));
                    self::check($lifecycle->current($binding) === null, 'Old grant resurrected on route round trip.');
                }
                $result[$profile] = ['direct_round_trip_old_grants_fenced' => true];

                continue;
            }

            $relayStart = $this->relayChannels();
            $before = $this->events();
            $stale = null;
            if ($mode === 'relay') {
                // Obtain a genuine code on the original approved Direct route.
                $stale = $this->authorize($target, $owner, 'alpha');
                self::check($transport->change($target, $transport->revision($target), 'mixed-native-relay'), 'Personal selected Relay binding failed.');
                $target->refresh();
                $before = $this->events();
                $denied = $this->invoke($tokens['alpha'], $targetId);
                self::check(($denied['ok'] ?? true) === false && $this->events() === $before, 'Prior Direct personal grant survived Relay change.');
            }
            $candidate = $oauth->discover($target, $guard);
            if ($mode === 'direct' && $profile === 'cimd') {
                self::check(! isset($candidate['issuer']) && count($candidate['issuers']) === 2, 'Multiple live issuers were silently selected.');
                $candidate = $oauth->discover($target, $guard, 'https://11.22.33.48/issuer/cimd');
            }
            self::check(($candidate['issuer'] ?? null) === 'https://11.22.33.48/issuer/'.$profile
                && ($candidate['resource'] ?? null) === $resource
                && str_ends_with($candidate['provider']['token_endpoint'], '?tenant=fixture'), 'Live discovery or endpoint query mismatch.');
            $this->approve($target, $guard, $candidate, $profile, $registration, $method);
            if ($stale !== null) {
                $count = $this->events();
                self::failure(fn () => $this->complete($target, $owner, $stale), 'invalid_state');
                self::check($count === $this->events(), 'Stale callback reached provider.');
            }
            foreach ($actors as $name => $actor) {
                $binding = $oauth->binding($target->fresh(), $actor, $this->guard($actor, $target));
                self::check($lifecycle->current($binding) === null, 'User grant was implicitly inherited.');
                $this->complete($target, $actor, $this->authorize($target, $actor, $name));
            }
            $this->checkActors($targetId, $tokens);
            self::check($target->fresh()->transportKind() === ($mode === 'relay' ? 'relay' : 'direct'), 'Wrong persisted route.');
            $channels = $this->relayChannels() - $relayStart;
            $wireRequests = count(array_filter(array_slice($this->events(), count($before)), static fn (string $line): bool => preg_match('~ (challenge|resource_metadata|issuer_metadata|register|token|revoke|mcp (alpha|beta)|invalid_token)$~D', $line) === 1));
            if ($mode === 'relay') {
                self::check($channels === $wireRequests && $channels > 0, 'Selected SOCKS channel count did not match actual Gateway-to-peer HTTPS requests.');
            } else {
                self::check($channels === 0, 'Direct unexpectedly used selected Relay.');
            }
            $result[$profile] = ['registration' => $registration, 'auth' => $method, 'resource_discovery' => true,
                'issuer_discovery' => true, 'query_endpoints' => true, 'two_users_two_clients' => true,
                'route' => $mode, 'gateway_peer_https_requests' => $wireRequests, 'observed_peer_socks_channels' => $channels, 'stale_callback_fenced' => $stale !== null];
        }

        if (in_array($mode, ['direct', 'relay'], true)) {
            $target = Target::query()->where('target_id', 'mixed-personal-cimd')->sole();
            $binding = fn () => $oauth->binding($target->fresh(), $owner, $this->guard($owner, $target));
            // Actual short provider-issued expiry, not a modified DB timestamp.
            $short = $this->root.'/peer/cimd-short-alpha';
            touch($short);
            try {
                $this->complete($target, $owner, $this->authorize($target, $owner, 'alpha'));
            } finally {
                unlink($short);
            }
            sleep(2);
            $before = $this->countEvent('cimd refresh_token alpha');
            $first = $this->invoke($tokens['alpha'], $target->target_id);
            self::check(($first['ok'] ?? false) && ($first['result']['structuredContent']['profile'] ?? null) === 'alpha'
                && $this->countEvent('cimd refresh_token alpha') === $before + 1, 'Real personal refresh did not rotate once.');
            $this->checkActors($target->target_id, $tokens);
            $result['refresh'] = ['actual_expiry' => true, 'single_rotation' => true, 'two_actor_isolation' => true];
            $result['concurrent_refresh'] = $this->concurrentRefresh($target, $owner, $tokens, $mode === 'relay');
            $target->refresh();

            if ($mode === 'direct') {
                $guard = $this->guard($owner, $target);
                $candidate = $oauth->discover($target, $guard);
                self::check($candidate['issuer'] === 'https://11.22.33.48/issuer/cimd' && count($candidate['issuers']) === 2, 'Rediscovery lost the approved issuer or alternative.');
                $oldCallback = $this->authorize($target, $owner, 'alpha');
                foreach (['cimdalt', 'cimd'] as $issuer) {
                    $candidate = $oauth->discover($target, $guard, 'https://11.22.33.48/issuer/'.$issuer);
                    $this->approve($target, $guard, $candidate, 'cimd', 'cimd', 'none');
                    foreach ($actors as $name => $actor) {
                        self::check($lifecycle->current($oauth->binding($target->fresh(), $actor, $this->guard($actor, $target))) === null, 'Previous issuer grant survived selection change.');
                        $this->complete($target, $actor, $this->authorize($target, $actor, $name));
                    }
                    $this->checkActors($target->target_id, $tokens);
                }
                $before = $this->events();
                self::failure(fn () => $this->complete($target, $owner, $oldCallback), 'invalid_state');
                self::check($before === $this->events(), 'Old issuer callback was dispatched.');
                $result['issuer_selection'] = ['real_multiple_issuers' => true, 'explicit_selection_round_trip' => true, 'stale_grants_and_callback_fenced' => true];
                $unknown = $this->root.'/peer/cimd-unknown-scope-alpha';
                touch($unknown);
                try {
                    self::check($this->invoke($tokens['alpha'], $target->target_id)['ok'] === false, 'Provider scope challenge was ignored.');
                    $status = $oauth->status($target, $owner, $guard);
                    self::check($status['state'] === 'additional_scope' && $status['scope_details_unknown'] === true, 'Unknown scope challenge was not preserved.');
                    self::check($this->invoke($tokens['beta'], $target->target_id)['ok'] === true, 'Scope challenge affected other user.');
                } finally {
                    unlink($unknown);
                }
                $this->complete($target, $owner, $this->authorize($target, $owner, 'alpha'));
                self::check($oauth->status($target, $owner, $guard)['scope_details_unknown'] === false, 'Explicit relinking did not clear unknown scope challenge.');
                $result['unknown_scope'] = ['real_403_without_scope_names' => true, 'isolated' => true, 'explicit_relink_cleared' => true];
                $callback = $this->authorize($target, $owner, 'alpha');
                $before = $this->countEvent('cimd authorization_code alpha');
                $uncertain = $this->root.'/peer/cimd-uncertain-code';
                touch($uncertain);
                try {
                    self::failure(fn () => $this->complete($target, $owner, $callback), 'oauth_token_exchange_unconfirmed');
                    self::failure(fn () => $this->complete($target, $owner, $callback), 'invalid_state');
                    self::check($this->countEvent('cimd authorization_code alpha') === $before + 1, 'Unconfirmed authorization code was replayed.');
                } finally {
                    unlink($uncertain);
                }
                $this->complete($target, $owner, $this->authorize($target, $owner, 'alpha'));
                $result['uncertain_code'] = ['remote_consumption' => true, 'no_callback_replay' => true, 'explicit_relink' => true];
                $unconfirmed = $adapter->register(['target_id' => 'mixed-personal-dcr-uncertain', 'display_name' => 'Disposable uncertain DCR',
                    'mcp_endpoint_url' => 'https://11.22.33.48/personal/dcr', 'mcp_auth_mode' => 'user_oauth']);
                $unconfirmedGuard = $this->guard($owner, $unconfirmed);
                $candidate = $oauth->discover($unconfirmed, $unconfirmedGuard);
                $uncertain = $this->root.'/peer/dcr-uncertain-register';
                touch($uncertain);
                try {
                    $before = $this->countEvent('dcr register');
                    self::failure(fn () => $this->approve($unconfirmed, $unconfirmedGuard, $candidate, 'dcr', 'dcr', 'client_secret_basic'), 'oauth_registration_unconfirmed');
                    $candidate = $oauth->discover($unconfirmed, $unconfirmedGuard);
                    self::failure(fn () => $this->approve($unconfirmed, $unconfirmedGuard, $candidate, 'dcr', 'dcr', 'client_secret_basic'), 'oauth_registration_unconfirmed');
                    self::check($this->countEvent('dcr register') === $before + 1, 'Unconfirmed dynamic registration was replayed.');
                } finally {
                    unlink($uncertain);
                }
                $result['uncertain_registration'] = ['remote_creation_unconfirmed' => true, 'no_replay' => true];
                touch($short);
                try {
                    $this->complete($target, $owner, $this->authorize($target, $owner, 'alpha'));
                } finally {
                    unlink($short);
                }
                sleep(2);
                $uncertain = $this->root.'/peer/cimd-uncertain-refresh';
                touch($uncertain);
                try {
                    $before = $this->countEvent('cimd refresh_token alpha');
                    self::failure(fn () => $lifecycle->ready($binding()), 'oauth_token_exchange_unconfirmed');
                    self::failure(fn () => $lifecycle->ready($binding()), 'oauth_refresh_pending');
                    self::check($this->countEvent('cimd refresh_token alpha') === $before + 1, 'Unconfirmed refresh was replayed.');
                } finally {
                    unlink($uncertain);
                }
                $this->complete($target, $owner, $this->authorize($target, $owner, 'alpha'));
                self::check($this->invoke($tokens['beta'], $target->target_id)['ok'] === true, 'Uncertain refresh affected other user.');
                $result['uncertain_refresh'] = ['consumed_remote_refresh_unconfirmed' => true, 'no_replay' => true, 'explicit_relink' => true];

                $uncertain = $this->root.'/peer/cimd-uncertain-revoke';
                touch($uncertain);
                try {
                    $before = $this->countEvent('cimd revoke');
                    self::check($oauth->disconnect($target, $owner, $this->guard($owner, $target)) === 'remote_unconfirmed'
                        && $this->countEvent('cimd revoke') === $before + 1, 'Uncertain revoke outcome was not truthful.');
                    self::check($lifecycle->current($binding()) === null, 'Unconfirmed revocation retained local grant.');
                } finally {
                    unlink($uncertain);
                }
                self::check($this->invoke($tokens['beta'], $target->target_id)['ok'] === true, 'Uncertain revocation affected other user.');
                $this->complete($target, $owner, $this->authorize($target, $owner, 'alpha'));
                $result['uncertain_revoke'] = ['local_unlink_remote_unconfirmed' => true, 'other_user_retained' => true];
            }
            $before = $this->countEvent('cimd revoke');
            self::check($oauth->disconnect($target, $owner, $this->guard($owner, $target)) === 'revoked'
                && $this->countEvent('cimd revoke') === $before + 2, 'Confirmed personal revoke did not reach both endpoints.');
            self::check($lifecycle->current($binding()) === null && $this->invoke($tokens['beta'], $target->target_id)['ok'] === true,
                'Personal disconnect did not isolate other grant.');
            $this->complete($target, $owner, $this->authorize($target, $owner, 'alpha'));
            $result['revoke'] = ['refresh_and_access_revoked' => true, 'local_unlinked' => true, 'other_user_retained' => true];
        }

        return $result;
    }

    /** A provider barrier holds a real refresh response after consuming its token. */
    private function concurrentRefresh(Target $target, User $owner, array $tokens, bool $routeRoundTrip): array
    {
        $oauth = app(GenericMcpOAuth::class);
        $lifecycle = app(DownstreamOAuthLifecycle::class);
        $transport = app(TargetTransportBinding::class);
        $short = $this->root.'/peer/cimd-short-alpha';
        touch($short);
        try {
            $this->complete($target, $owner, $this->authorize($target, $owner, 'alpha'));
        } finally {
            unlink($short);
        }
        sleep(2);
        $hold = $this->root.'/peer/cimd-hold-refresh';
        touch($hold);
        $before = $this->countEvent('cimd refresh_token alpha');
        $process = proc_open([PHP_BINARY, '-d', 'curl.cainfo='.$this->root.'/secrets/tls.crt',
            '-d', 'openssl.cafile='.$this->root.'/secrets/tls.crt', __DIR__.'/seed.php', 'personal-oauth', 'refresh-worker'],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        self::check(is_resource($process), 'Could not start second real refresh worker.');
        fclose($pipes[0]);
        try {
            $deadline = hrtime(true) + 5_000_000_000;
            while ($this->countEvent('cimd refresh_token alpha') === $before && hrtime(true) < $deadline) {
                usleep(20000);
            }
            self::check($this->countEvent('cimd refresh_token alpha') === $before + 1, 'Refresh barrier was not reached.');
            self::failure(fn () => $lifecycle->ready($oauth->binding($target->fresh(), $owner, $this->guard($owner, $target))), 'oauth_refresh_pending');
            self::check($this->invoke($tokens['beta'], $target->target_id)['ok'] === true, 'Concurrent refresh blocked unrelated actor.');
            if ($routeRoundTrip) {
                self::check($transport->change($target, $transport->revision($target), null), 'In-flight Relay to Direct transition failed.');
                $target->refresh();
                self::check($transport->change($target, $transport->revision($target), 'mixed-native-relay'), 'In-flight Direct to Relay transition failed.');
                $target->refresh();
            }
        } finally {
            unlink($hold);
            $stdout = stream_get_contents($pipes[1]);
            $stderr = stream_get_contents($pipes[2]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $exit = proc_close($process);
        }
        self::check($exit === 0 && $stderr === '', 'Real refresh worker did not complete cleanly.');
        $outcome = json_decode($stdout, true, 512, JSON_THROW_ON_ERROR)['outcome'];
        self::check($this->countEvent('cimd refresh_token alpha') === $before + 1, 'Concurrent lifecycle duplicated token dispatch.');
        if ($routeRoundTrip) {
            self::check(in_array($outcome, ['target_changed', 'oauth_profile_changed', 'oauth_grant_changed'], true), 'Stale in-flight refresh was adopted.');
            $guard = $this->guard($owner, $target);
            $candidate = $oauth->discover($target, $guard);
            $this->approve($target, $guard, $candidate, 'cimd', 'cimd', 'none');
            $other = User::query()->findOrFail($this->state['personal_actor_id']);
            foreach (['alpha' => $owner, 'beta' => $other] as $name => $actor) {
                self::check($lifecycle->current($oauth->binding($target->fresh(), $actor, $this->guard($actor, $target))) === null,
                    'Prior grant resurrected after in-flight route round trip.');
                $this->complete($target, $actor, $this->authorize($target, $actor, $name));
            }
        } else {
            self::check($outcome === 'refreshed', 'Admitted refresh failed to settle.');
        }
        $this->checkActors($target->target_id, $tokens);

        return ['single_wire_refresh' => true, 'same_user_claim_fenced' => true, 'other_user_live' => true,
            'stale_refresh_after_route_round_trip_fenced' => $routeRoundTrip];
    }

    private function guard(User $actor, Target $target): Closure
    {
        return app(GenericMcpOAuthAccess::class)->guard($actor, $target);
    }

    private function approve(Target $target, Closure $guard, array $candidate, string $profile, string $registration, string $method): void
    {
        $clientId = null;
        $secret = null;
        if ($profile === 'manual') {
            $path = $this->root.'/peer/manual-registration.json';
            if (! is_file($path)) {
                file_put_contents($path, json_encode(['client_id' => 'fixture-manual-client', 'secret' => bin2hex(random_bytes(32)),
                    'redirect' => $candidate['redirect_uri']], JSON_THROW_ON_ERROR), LOCK_EX);
                chmod($path, 0600);
            }
            $data = json_decode((string) file_get_contents($path), true, 512, JSON_THROW_ON_ERROR);
            $clientId = $data['client_id'];
            $secret = $data['secret'];
        }
        app(GenericMcpOAuth::class)->approve($target, $guard, $candidate, $registration, $method, $clientId, $secret, 'endpoint');
    }

    /** Obtain a real code from the independent TLS peer, using a test account. */
    private function authorize(Target $target, User $actor, string $account): array
    {
        $session = bin2hex(random_bytes(20));
        $url = app(GenericMcpOAuth::class)->link($target->fresh(), $actor, $this->guard($actor, $target), $session);
        self::check(str_starts_with($url, 'https://11.22.33.48/oauth-fixture/') && str_contains($url, 'tenant=fixture'), 'Authorization endpoint query lost.');
        $response = $this->http()->get($url, ['headers' => ['Cookie' => 'fixture_account='.$account]]);
        self::check($response->getStatusCode() === 302, 'Independent provider refused authorization.');
        $callback = $response->getHeaderLine('Location');
        $redirect = explode('?', $callback, 2)[0];
        parse_str((string) parse_url($callback, PHP_URL_QUERY), $parameters);
        self::check(str_starts_with($redirect, 'https://11.22.33.45/oauth/targets/callback/') && isset($parameters['state'], $parameters['code'], $parameters['iss']), 'Provider returned invalid callback.');

        return ['session' => $session, 'redirect' => $redirect, 'parameters' => $parameters];
    }

    private function complete(Target $target, User $actor, array $callback): void
    {
        $binding = app(GenericMcpOAuth::class)->binding($target->fresh(), $actor, $this->guard($actor, $target), true);
        $parameters = $callback['parameters'];
        app(DownstreamOAuthLifecycle::class)->complete($binding, $parameters['state'], $callback['session'], $callback['redirect'],
            $parameters['code'], $parameters['iss'], null);
    }

    private function http(): PersonalHttp
    {
        return new PersonalHttp(['verify' => $this->root.'/secrets/tls.crt', 'proxy' => '', 'timeout' => 30,
            'http_errors' => false, 'allow_redirects' => false]);
    }

    private function invoke(string $token, string $targetId): array
    {
        $client = PersonalMcpClient::builder()->setClientInfo('installed-personal-qualification', '1.0.0')->setMaxRetries(0)
            ->setInitTimeout(8)->setRequestTimeout(30)->build();
        $client->connect(new PersonalMcpTransport(endpoint: 'https://11.22.33.45/mcp',
            headers: ['Authorization' => 'Bearer '.$token], httpClient: $this->http()));
        try {
            return $client->callTool('mcp-tool-call', ['target_id' => $targetId, 'name' => 'fixture.echo',
                'arguments_json' => '{"subject":"personal-qualification"}'])->structuredContent ?? [];
        } finally {
            $client->disconnect();
        }
    }

    private function checkActors(string $targetId, array $tokens): void
    {
        foreach ($tokens as $actor => $token) {
            $result = $this->invoke($token, $targetId);
            self::check(($result['ok'] ?? false) && ($result['result']['structuredContent']['profile'] ?? null) === ($actor === 'beta' ? 'beta' : 'alpha'),
                'Real MCP SDK actor/client isolation or selected call failed.');
        }
    }

    private function events(): array
    {
        $path = $this->root.'/peer/personal-events';

        return is_file($path) ? file($path, FILE_IGNORE_NEW_LINES) : [];
    }

    private function countEvent(string $event): int
    {
        return count(array_keys($this->events(), $event, true));
    }

    private function relayChannels(): int
    {
        $path = $this->root.'/secrets/relay-client-debug.log';

        return is_file($path) ? substr_count((string) file_get_contents($path), 'dynamic request: socks5 host 11.22.33.48 port 443') : 0;
    }

    private static function check(bool $ok, string $message): void
    {
        if (! $ok) {
            throw new RuntimeException($message);
        }
    }

    private static function failure(Closure $call, string $reason): void
    {
        try {
            $call();
        } catch (OutboundRequestException $exception) {
            self::check($exception->reason === $reason, 'Unexpected OAuth failure: '.$exception->reason);

            return;
        }
        throw new RuntimeException('Expected OAuth failure: '.$reason);
    }
}
