<?php

declare(strict_types=1);

use GuzzleHttp\Psr7\ServerRequest;
use Mcp\Server;
use Mcp\Server\Session\FileSessionStore;
use Mcp\Server\Transport\Http\Middleware\CorsMiddleware;
use Mcp\Server\Transport\Http\Middleware\DnsRebindingProtectionMiddleware;
use Mcp\Server\Transport\StreamableHttpTransport;

// Independent SDK server in the existing disposable network namespace.
// This file is a test router, never an installed Gateway endpoint.
$root = (string) getenv('MIXED_ROOT');
if (PHP_SAPI !== 'cli-server' || ! str_starts_with(basename($root), 'mcp-gateway-installed-112-')
    || ($_SERVER['REMOTE_ADDR'] ?? '') !== '127.0.0.1') {
    http_response_code(403);
    exit;
}
require $root.'/gateway/vendor/autoload.php';
$request = ServerRequest::fromGlobals();
$path = $request->getUri()->getPath();
require __DIR__.'/rest-peer.php';
if (str_starts_with($path, '/rest/') || $path === '/.well-known/oauth-authorization-server/rest/issuer') {
    installedRestPeer($root, $request);
}
require __DIR__.'/generic-mcp-oauth-peer.php';
$personal = InstalledPersonalOAuthPeer::handle($root, $request);
if ($personal === null && ! in_array($path, ['/modern', '/modern/', '/legacy'], true)) {
    http_response_code(404);
    exit;
}
$modern = $personal !== null || in_array($path, ['/modern', '/modern/'], true);
$authorization = $request->getHeaderLine('Authorization');
$secret = trim((string) file_get_contents($root.'/secrets/generic-mcp-token'));
if ($personal === null && (($modern && ($secret === '' || ! hash_equals('Bearer '.$secret, $authorization)))
    || (! $modern && $authorization !== ''))) {
    http_response_code(401);
    exit;
}
$state = $root.'/peer';
$wire = json_decode((string) $request->getBody());
$request->getBody()->rewind();
$method = $request->getMethod() === 'DELETE' ? 'DELETE' : ($wire->method ?? 'unknown');
file_put_contents($state.'/events', ($modern ? 'modern' : 'legacy').' '.$method."\n", FILE_APPEND | LOCK_EX);
$builder = Server::builder()->setServerInfo('independent-installed-generic-fixture', '1.0.0')
    ->setSession(new FileSessionStore($state.'/sessions'))
    ->setHeaderValidator(true)
    ->addTool(
        handler: static fn (string $subject, mixed $document = null): array => [
            'subject' => $subject, 'profile' => $personal ?? ($modern ? 'modern' : 'legacy'),
            ...($document !== null ? ['document' => $document] : []),
        ],
        name: 'fixture.echo',
        description: 'Independent SDK echo fixture',
        inputSchema: ['type' => 'object', 'properties' => ['subject' => ['type' => 'string', 'x-mcp-header' => 'Subject'], 'document' => ['type' => 'object']], 'required' => ['subject']],
        outputSchema: ['type' => 'object', 'properties' => ['subject' => ['type' => 'string'], 'profile' => ['type' => 'string'], 'document' => ['type' => 'object']]],
    );
if (! $modern) {
    $builder->withoutModernEra();
}
// Deliberate synthetic catalog in the existing owned fixture only.
if ($personal === null && is_file($state.'/discovery-scale')) {
    $builder->setPaginationLimit(25);
    $properties = [];
    for ($field = 0; $field < 30; $field++) {
        $properties['field_'.$field] = ['type' => 'string', 'description' => 'Synthetic request field '.$field];
    }
    for ($i = 0; $i < 100; $i++) {
        $builder->addTool(handler: static fn (): array => ['synthetic' => true],
            name: sprintf('fixture.scale.%03d', $i), description: 'Synthetic catalog operation '.$i,
            inputSchema: ['type' => 'object', 'properties' => $properties]);
    }
}
if (is_file($state.'/dynamic')) {
    $builder->addTool(handler: static fn (): array => ['dynamic' => true], name: 'fixture.dynamic',
        description: 'Tool added without Gateway changes',
        inputSchema: ['type' => 'object'], outputSchema: ['type' => 'object', 'properties' => ['dynamic' => ['type' => 'boolean']]]);
}
$response = $builder->build()->run(new StreamableHttpTransport($request, middleware: [
    new CorsMiddleware, new DnsRebindingProtectionMiddleware(['11.22.33.48']),
]));
http_response_code($response->getStatusCode());
$sse = $modern && $method === 'tools/call' && $response->getStatusCode() === 200;
foreach ($response->getHeaders() as $name => $values) {
    if (strtolower($name) === 'content-length' || ($sse && strtolower($name) === 'content-type')) {
        continue;
    }
    foreach ($values as $value) {
        header($name.': '.$value, false);
    }
}
if ($sse) {
    // Use the real SDK response and wrap it as a completed SSE POST response.
    header('Content-Type: text/event-stream');
    echo 'data: '.(string) $response->getBody()."\n\n";
} else {
    echo (string) $response->getBody();
}
