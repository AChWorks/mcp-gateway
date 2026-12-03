<?php

declare(strict_types=1);

use Psr\Http\Message\ServerRequestInterface;

/** Actual HTTPS REST peer, reachable only inside the existing owned namespace. */
function installedRestSecret(string $root, string $purpose): string
{
    return hash_hmac('sha256', 'rest-fixture-'.$purpose, trim((string) file_get_contents($root.'/secrets/generic-mcp-token')));
}

function installedRestEvents(string $root): array
{
    $path = $root.'/peer/rest-events';

    return is_file($path) ? (file($path, FILE_IGNORE_NEW_LINES) ?: []) : [];
}

function installedRestPeer(string $root, ServerRequestInterface $request): never
{
    $path = $request->getUri()->getPath();
    $method = $request->getMethod();
    $auth = $request->getHeaderLine('Authorization');
    $cookie = $request->getHeaderLine('Cookie');
    $record = static function (string $event) use ($root): void {
        file_put_contents($root.'/peer/rest-events', $event."\n", FILE_APPEND | LOCK_EX);
    };
    $reply = static function (int $status, mixed $data = null, string $type = 'application/json'): never {
        http_response_code($status);
        header('Content-Type: '.$type);
        if ($data !== null) {
            echo $type === 'application/json' ? json_encode($data, JSON_THROW_ON_ERROR) : $data;
        }
        exit;
    };
    if ($path === '/.well-known/oauth-authorization-server/rest/issuer') {
        $record('issuer');
        if ($method !== 'GET' || $auth !== '' || $cookie !== '') {
            $reply(400);
        }
        $reply(200, ['issuer' => 'https://11.22.33.48/rest/issuer',
            'token_endpoint' => 'https://11.22.33.48/rest/token',
            'grant_types_supported' => ['client_credentials'], 'token_endpoint_auth_methods_supported' => ['client_secret_basic']]);
    }
    if ($path === '/rest/token') {
        $record('token');
        parse_str((string) $request->getBody(), $form);
        if ($method !== 'POST' || $cookie !== ''
            || ! hash_equals('Basic '.base64_encode('fixture-rest:'.installedRestSecret($root, 'service')), $auth)
            || $form !== ['grant_type' => 'client_credentials', 'scope' => 'read']) {
            $reply(400, ['error' => 'invalid_request']);
        }
        $token = bin2hex(random_bytes(32));
        file_put_contents($root.'/peer/rest-current-token', $token, LOCK_EX);
        $reply(200, ['token_type' => 'Bearer', 'access_token' => $token, 'expires_in' => 3600, 'scope' => 'read']);
    }
    if (in_array($path, ['/rest/spec.json', '/rest/types.json'], true)) {
        $record($path === '/rest/spec.json' ? 'spec' : 'ref');
        if ($method !== 'GET' || $cookie !== '' || ! hash_equals('Bearer '.installedRestSecret($root, 'document'), $auth)) {
            $reply(401);
        }
        if ($path === '/rest/types.json') {
            $reply(200, ['Tag' => ['type' => 'string']]);
        }
        $reply(200, ['openapi' => '3.1.0', 'info' => ['title' => 'Installed REST fixture', 'version' => '1'],
            'paths' => ['/items/{id}' => ['get' => ['operationId' => 'fixture.items',
                'parameters' => [
                    ['name' => 'id', 'in' => 'path', 'required' => true, 'schema' => ['type' => 'string']],
                    ['name' => 'tag', 'in' => 'query', 'style' => 'form', 'explode' => true,
                        'schema' => ['type' => 'array', 'items' => ['$ref' => 'types.json#/Tag']]],
                    ['name' => 'active', 'in' => 'query', 'schema' => ['type' => 'boolean']],
                ], 'responses' => ['200' => ['description' => 'Fixture']]]]]]);
    }
    if ($method === 'HEAD' && in_array($path, ['/rest/api', '/rest/service'], true)) {
        $record('head');
        $reply($auth === '' && $cookie === '' ? 401 : 400);
    }
    if (str_starts_with($path, '/rest/service/')) {
        $suffix = substr($path, strlen('/rest/service'));
        $record('service '.$method.' '.(in_array($suffix, ['/health', '/reject'], true) ? $suffix : '/unexpected'));
        $tokenFile = $root.'/peer/rest-current-token';
        $token = is_file($tokenFile) ? trim((string) file_get_contents($tokenFile)) : '';
        if ($token === '' || $cookie !== '' || ! hash_equals('Bearer '.$token, $auth)) {
            $reply(401);
        }
        if ($suffix === '/reject' && $method === 'POST') {
            header('WWW-Authenticate: Bearer error="invalid_token"');
            $reply(401, ['error' => 'expired']);
        }
        if ($suffix === '/health' && $method === 'GET') {
            $reply(200, ['service' => true]);
        }
        $reply(404);
    }
    if (str_starts_with($path, '/rest/api/')) {
        $suffix = substr($path, strlen('/rest/api'));
        $record('api '.$method.' '.(in_array($suffix, ['/health', '/items/item-1', '/binary', '/form'], true) ? $suffix : '/unexpected'));
        $secret = installedRestSecret($root, 'api');
        if (! hash_equals('Bearer '.$secret, $auth) || ! hash_equals('fixture_auth='.installedRestSecret($root, 'cookie'), $cookie)) {
            $reply(401);
        }
        if ($suffix === '/health' && $method === 'GET') {
            $reply(200, ['healthy' => true]);
        }
        if ($suffix === '/items/item-1' && $method === 'GET') {
            // Deliberate credential echo verifies loss-aware projection; never log it.
            $reply(200, ['query' => $request->getUri()->getQuery(), 'echo' => $secret, 'safe' => ['count' => 2]]);
        }
        if ($suffix === '/binary' && $method === 'POST'
            && $request->getHeaderLine('Content-Type') === 'application/octet-stream') {
            $reply(200, (string) $request->getBody(), 'application/octet-stream');
        }
        if ($suffix === '/form' && $method === 'POST'
            && $request->getHeaderLine('Content-Type') === 'application/x-www-form-urlencoded') {
            $reply(200, ['wire' => (string) $request->getBody()]);
        }
        $reply(404);
    }
    $reply(404);
}
