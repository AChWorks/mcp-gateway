<?php

declare(strict_types=1);

use Firebase\JWT\JWK;
use Firebase\JWT\JWT;
use GuzzleHttp\Client as FixtureHttp;
use GuzzleHttp\Psr7\ServerRequest;

/**
 * Independent, disposable HTTPS provider for the installed mixed qualification.
 * No Gateway classes, HTTP fakes, real accounts or production credentials.
 * Only reached behind the existing peer router in its private network namespace.
 */
final class InstalledPersonalOAuthPeer
{
    private const ORIGIN = 'https://11.22.33.48';

    private const GATEWAY = 'https://11.22.33.45';

    private const PROFILES = [
        'cimd' => 'none',
        'cimdalt' => 'none',
        'dcr' => 'client_secret_basic',
        'manual' => 'client_secret_post',
        'rest' => 'client_secret_post',
        'jwt' => 'private_key_jwt',
    ];

    public static function handle(string $root, ServerRequest $request): ?string
    {
        $path = $request->getUri()->getPath();
        if (! preg_match('~^/personal/(rest)/health$~D', $path, $match)
            && ! preg_match('~^(?:/\.well-known/oauth-protected-resource)?/personal/([a-z]+)$~D', $path, $match)
            && ! preg_match('~^/\.well-known/oauth-authorization-server/issuer/([a-z]+)$~D', $path, $match)
            && ! preg_match('~^/oauth-fixture/([a-z]+)/(authorize|token|register|revoke)$~D', $path, $match)) {
            return null;
        }
        $profile = $match[1];
        $method = self::PROFILES[$profile] ?? null;
        self::require($method !== null, 'unknown_profile');
        $issuer = self::ORIGIN.'/issuer/'.$profile;
        $resourceProfile = $profile === 'cimdalt' ? 'cimd' : $profile;
        $resource = self::ORIGIN.'/personal/'.$resourceProfile;
        $base = self::ORIGIN.'/oauth-fixture/'.$profile.'/';
        $statePath = $root.'/peer/personal-'.$resourceProfile.'.json';
        $event = static function (string $name) use ($root, $profile): void {
            file_put_contents($root.'/peer/personal-events', $profile.' '.$name."\n", FILE_APPEND | LOCK_EX);
        };

        if (str_starts_with($path, '/.well-known/oauth-protected-resource/')) {
            self::require($request->getMethod() === 'GET' && $request->getHeaderLine('Authorization') === '', 'resource_request');
            $event('resource_metadata');
            self::json(['resource' => $resource, 'authorization_servers' => $profile === 'cimd' ? [$issuer, self::ORIGIN.'/issuer/cimdalt'] : [$issuer], 'scopes_supported' => ['read']]);
        }
        if (str_starts_with($path, '/.well-known/oauth-authorization-server/')) {
            self::require($request->getMethod() === 'GET' && $request->getHeaderLine('Authorization') === '', 'issuer_request');
            $event('issuer_metadata');
            self::json([
                'issuer' => $issuer,
                'authorization_endpoint' => $base.'authorize?tenant=fixture',
                'token_endpoint' => $base.'token?tenant=fixture',
                'revocation_endpoint' => $base.'revoke?tenant=fixture',
                ...($profile === 'dcr' ? ['registration_endpoint' => $base.'register?tenant=fixture'] : []),
                'client_id_metadata_document_supported' => in_array($profile, ['cimd', 'cimdalt', 'jwt'], true),
                'authorization_response_iss_parameter_supported' => true,
                'response_types_supported' => ['code'],
                'grant_types_supported' => ['authorization_code', 'refresh_token'],
                'code_challenge_methods_supported' => ['S256'],
                'token_endpoint_auth_methods_supported' => [$method],
                'revocation_endpoint_auth_methods_supported' => [$method],
                'token_endpoint_auth_signing_alg_values_supported' => ['RS256'],
                'revocation_endpoint_auth_signing_alg_values_supported' => ['RS256'],
            ]);
        }
        if ($path === '/personal/'.$profile && $request->getHeaderLine('Authorization') === '') {
            $event('challenge');
            header('WWW-Authenticate: Bearer resource_metadata="'.self::ORIGIN.'/.well-known/oauth-protected-resource/personal/'.$profile.'", scope="read"');
            self::json([], 401);
        }

        // Serialized provider state, stored only in the temporary peer directory.
        $file = fopen($statePath, 'c+');
        self::require($file !== false && flock($file, LOCK_EX), 'fixture_state');
        chmod($statePath, 0600);
        $raw = stream_get_contents($file);
        $state = $raw === '' ? ['clients' => [], 'codes' => [], 'tokens' => [], 'refresh' => [], 'assertions' => []]
            : json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        $save = static function () use ($file, &$state): void {
            rewind($file);
            ftruncate($file, 0);
            fwrite($file, json_encode($state, JSON_THROW_ON_ERROR));
            fflush($file);
            flock($file, LOCK_UN);
            fclose($file);
        };

        if ($path === '/personal/'.$profile || ($profile === 'rest' && $path === '/personal/rest/health')) {
            $authorization = $request->getHeaderLine('Authorization');
            $token = str_starts_with($authorization, 'Bearer ') ? substr($authorization, 7) : '';
            $grant = $state['tokens'][$token] ?? null;
            $save();
            if ($grant === null || $grant['expires'] <= time()) {
                $event('invalid_token');
                header('WWW-Authenticate: Bearer error="invalid_token"');
                self::json([], 401);
            }
            if ($profile === 'rest') {
                self::require($path === '/personal/rest/health' && $request->getMethod() === 'GET', 'rest_resource');
                $event('rest '.$grant['account']);
                self::json(['account' => $grant['account']]);
            }
            $event('mcp '.$grant['account']);
            $wire = json_decode((string) $request->getBody());
            $request->getBody()->rewind();
            if (($wire->method ?? null) === 'tools/call' && is_file($root.'/peer/'.$profile.'-unknown-scope-'.$grant['account'])) {
                header('WWW-Authenticate: Bearer error="insufficient_scope"');
                self::json([], 403);
            }

            return $grant['account'];
        }

        $operation = $match[2] ?? '';
        self::require(($request->getQueryParams()['tenant'] ?? null) === 'fixture', 'endpoint_query');
        $event($operation);
        if ($operation === 'register') {
            self::require($request->getMethod() === 'POST' && $profile === 'dcr', 'registration_method');
            $data = json_decode((string) $request->getBody(), true, 512, JSON_THROW_ON_ERROR);
            self::require(($data['token_endpoint_auth_method'] ?? '') === $method, 'registration_auth');
            $redirect = $data['redirect_uris'][0] ?? '';
            self::require(self::validCallback($redirect), 'registration_redirect');
            $clientId = bin2hex(random_bytes(20));
            $secret = bin2hex(random_bytes(32));
            $state['clients'][$clientId] = ['redirect' => $redirect, 'secret' => $secret];
            $save();
            if (is_file($root.'/peer/'.$profile.'-uncertain-register')) {
                self::json(['error' => 'temporarily_unavailable'], 503);
            }
            self::json(['client_id' => $clientId, 'client_secret' => $secret, 'client_secret_expires_at' => 0,
                'token_endpoint_auth_method' => $method, 'redirect_uris' => [$redirect]], 201);
        }

        if ($operation === 'authorize') {
            self::require($request->getMethod() === 'GET', 'authorization_method');
            $query = $request->getQueryParams();
            $account = $request->getCookieParams()['fixture_account'] ?? '';
            $clientId = $query['client_id'] ?? '';
            $redirect = $query['redirect_uri'] ?? '';
            self::require(in_array($account, ['alpha', 'beta'], true) && is_string($clientId)
                && self::validCallback($redirect) && ($query['resource'] ?? '') === $resource
                && ($query['response_type'] ?? '') === 'code' && ($query['code_challenge_method'] ?? '') === 'S256'
                && preg_match('~^[A-Za-z0-9_-]{43}$~D', $query['code_challenge'] ?? '') === 1
                && is_string($query['state'] ?? null) && ($query['scope'] ?? '') === 'read', 'authorization_parameters');
            if (in_array($profile, ['cimd', 'cimdalt', 'jwt'], true)) {
                self::require($clientId === $redirect.'/client.json', 'metadata_client');
                $document = self::getJson($root, $clientId);
                self::require(($document['client_id'] ?? null) === $clientId
                    && ($document['redirect_uris'] ?? null) === [$redirect]
                    && ($document['token_endpoint_auth_method'] ?? null) === $method, 'metadata_document');
                $state['clients'][$clientId] = ['redirect' => $redirect, 'issuer' => $issuer, 'jwks_uri' => $document['jwks_uri'] ?? null];
            } elseif (in_array($profile, ['manual', 'rest'], true)) {
                // Pre-enrolled fixture registration supplied by the runner.
                $registration = json_decode((string) file_get_contents($root.'/peer/'.$profile.'-registration.json'), true, 512, JSON_THROW_ON_ERROR);
                self::require($clientId === $registration['client_id'] && $redirect === $registration['redirect'], 'pre_registration');
                $state['clients'][$clientId] = ['redirect' => $redirect, 'secret' => $registration['secret']];
            }
            self::require(($state['clients'][$clientId]['redirect'] ?? null) === $redirect, 'registered_client');
            $code = bin2hex(random_bytes(32));
            $state['codes'][$code] = ['client' => $clientId, 'account' => $account, 'redirect' => $redirect,
                'challenge' => $query['code_challenge']];
            $save();
            header('Location: '.$redirect.'?'.http_build_query(['state' => $query['state'], 'code' => $code, 'iss' => $issuer], '', '&', PHP_QUERY_RFC3986), true, 302);
            exit;
        }

        self::require($request->getMethod() === 'POST', 'form_method');
        parse_str((string) $request->getBody(), $form);
        $clientId = $form['client_id'] ?? '';
        $secret = $form['client_secret'] ?? '';
        if ($method === 'client_secret_basic') {
            $header = $request->getHeaderLine('Authorization');
            self::require(str_starts_with($header, 'Basic '), 'basic_header');
            $decoded = base64_decode(substr($header, 6), true);
            self::require(is_string($decoded) && str_contains($decoded, ':'), 'basic_encoding');
            [$clientId, $secret] = array_map('urldecode', explode(':', $decoded, 2));
            self::require(! isset($form['client_secret']), 'basic_duplicate_secret');
        } else {
            self::require($request->getHeaderLine('Authorization') === '', 'unexpected_auth_header');
        }
        $client = $state['clients'][$clientId] ?? null;
        self::require(is_array($client) && ($client['issuer'] ?? $issuer) === $issuer, 'unknown_client');
        if (str_starts_with($method, 'client_secret_')) {
            self::require(is_string($secret) && hash_equals($client['secret'], $secret), 'client_secret');
        } elseif ($method === 'private_key_jwt') {
            self::require(($form['client_assertion_type'] ?? null) === 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer'
                && ($client['jwks_uri'] ?? null) === self::GATEWAY.'/oauth/jwks.json', 'assertion_profile');
            $jwks = self::getJson($root, $client['jwks_uri']);
            $claims = JWT::decode($form['client_assertion'] ?? '', JWK::parseKeySet($jwks));
            self::require($claims->iss === $clientId && $claims->sub === $clientId
                && $claims->aud === $base.$operation.'?tenant=fixture' && is_string($claims->jti ?? null)
                && ! isset($state['assertions'][$claims->jti]), 'assertion_identity');
            $state['assertions'][$claims->jti] = true;
        } else {
            self::require(! isset($form['client_secret']) && ! isset($form['client_assertion']), 'public_client');
        }

        if ($operation === 'revoke') {
            $token = $form['token'] ?? '';
            $store = ($form['token_type_hint'] ?? '') === 'refresh_token' ? 'refresh' : 'tokens';
            self::require(($state[$store][$token]['client'] ?? null) === $clientId, 'revocation_identity');
            unset($state[$store][$token]);
            $save();
            if (is_file($root.'/peer/'.$profile.'-uncertain-revoke')) {
                self::json(['error' => 'temporarily_unavailable'], 503);
            }
            self::json([]);
        }

        self::require($operation === 'token' && ($form['resource'] ?? '') === $resource, 'token_resource');
        $grantType = $form['grant_type'] ?? '';
        if ($grantType === 'authorization_code') {
            $code = $form['code'] ?? '';
            $grant = $state['codes'][$code] ?? null;
            $verifier = $form['code_verifier'] ?? '';
            self::require(is_array($grant) && $grant['client'] === $clientId && $grant['redirect'] === ($form['redirect_uri'] ?? '')
                && hash_equals($grant['challenge'], rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=')), 'code_pkce');
            unset($state['codes'][$code]);
        } else {
            self::require($grantType === 'refresh_token', 'grant_type');
            $refresh = $form['refresh_token'] ?? '';
            $grant = $state['refresh'][$refresh] ?? null;
            self::require(is_array($grant) && $grant['client'] === $clientId, 'refresh_identity');
            unset($state['refresh'][$refresh]);
        }
        $event($grantType.' '.$grant['account']);
        $access = bin2hex(random_bytes(32));
        $refresh = bin2hex(random_bytes(32));
        $ttl = is_file($root.'/peer/'.$profile.'-short-'.$grant['account']) ? 1 : 3600;
        $state['tokens'][$access] = ['client' => $clientId, 'account' => $grant['account'], 'expires' => time() + $ttl];
        $state['refresh'][$refresh] = ['client' => $clientId, 'account' => $grant['account']];
        $save();
        if ($grantType === 'refresh_token') {
            $hold = $root.'/peer/'.$profile.'-hold-refresh';
            $deadline = hrtime(true) + 8_000_000_000;
            while (is_file($hold) && hrtime(true) < $deadline) {
                clearstatcache(true, $hold);
                usleep(20000);
            }
            if (is_file($hold) || is_file($root.'/peer/'.$profile.'-uncertain-refresh')) {
                self::json(['error' => 'temporarily_unavailable'], 503);
            }
        } elseif (is_file($root.'/peer/'.$profile.'-uncertain-code')) {
            self::json(['error' => 'temporarily_unavailable'], 503);
        }
        self::json(['token_type' => 'Bearer', 'access_token' => $access, 'refresh_token' => $refresh, 'expires_in' => $ttl, 'scope' => 'read']);
    }

    private static function validCallback(mixed $url): bool
    {
        return is_string($url) && preg_match('~^https://11\.22\.33\.45/oauth/targets/callback/[a-f0-9]{64}$~D', $url) === 1;
    }

    private static function getJson(string $root, string $url): array
    {
        $client = new FixtureHttp(['verify' => $root.'/secrets/tls.crt', 'proxy' => '', 'timeout' => 5, 'allow_redirects' => false]);

        return json_decode((string) $client->get($url)->getBody(), true, 512, JSON_THROW_ON_ERROR);
    }

    private static function require(bool $valid, string $reason): void
    {
        if (! $valid) {
            self::json(['error' => 'invalid_request', 'fixture_check' => $reason], 400);
        }
    }

    private static function json(array $value, int $status = 200): never
    {
        http_response_code($status);
        header('Content-Type: application/json');
        header('Cache-Control: no-store');
        echo json_encode($value, JSON_THROW_ON_ERROR);
        exit;
    }
}
