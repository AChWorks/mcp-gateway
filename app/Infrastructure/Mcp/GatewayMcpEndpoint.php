<?php

namespace App\Infrastructure\Mcp;

use App\Infrastructure\Activity\ActivityRecorder;
use Illuminate\Http\Request;
use Mcp\Capability\Registry\Container;
use Mcp\Capability\Registry\ReferenceHandler;
use Mcp\Server;
use Mcp\Server\Session\FileSessionStore;
use Mcp\Server\Transport\Http\Middleware\CorsMiddleware;
use Mcp\Server\Transport\Http\Middleware\DnsRebindingProtectionMiddleware;
use Mcp\Server\Transport\StreamableHttpTransport;
use Symfony\Bridge\PsrHttpMessage\Factory\HttpFoundationFactory;
use Symfony\Bridge\PsrHttpMessage\Factory\PsrHttpFactory;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/** Transport and verified session boundary; tool registration is delegated. */
final readonly class GatewayMcpEndpoint
{
    public function handle(Request $request): Response
    {
        $observation = new McpProtocolObservation(app(ActivityRecorder::class));

        try {
            return $this->serve($request, $observation);
        } catch (Throwable $exception) {
            $observation->failed($request, $exception);

            // This is a failure constructing a response, not proof of
            // downstream rollback. Avoid framework logging of raw SQL/inputs.
            return $request->expectsJson()
                ? response()->json(['message' => 'Server Error'], 500)
                : response('Server Error', 500);
        }
    }

    private function serve(Request $request, McpProtocolObservation $observation): Response
    {
        $container = new Container;
        $builder = Server::builder()
            ->setContainer($container)
            ->setReferenceHandler(new GatewayToolResultHandler(new ReferenceHandler($container)))
            ->setEventDispatcher($observation)
            ->setLogger($observation)
            ->setServerInfo(
                name: 'mcp-gateway',
                version: (string) config('app.release_version'),
                description: 'Authenticated Target-aware MCP Gateway.',
            )
            ->setSession(new FileSessionStore(
                directory: storage_path('framework/mcp-sessions'),
                ttl: max(60, (int) config('oauth.mcp.session_ttl_seconds')),
            ));

        // Preserve the verified v2 ordering and dynamic tool schemas. A future
        // discovery strategy cannot alter the actual operation executors.
        // Laravel caches route-controller instances in a long-lived Router.
        // Resolve registrars on each invocation rather than in its constructor:
        // otherwise their request-scoped OperationalSettings may be stale on
        // subsequent requests. Keep the direct handle(Request) contract too.
        // Registrars describe the current catalog; resolve execution services
        // inside their selected SDK callbacks, not for every MCP request.
        app(TargetMcpToolRegistrar::class)->register($builder, $request);
        app(WordpressMcpToolRegistrar::class)->register($builder, $request);
        app(ArvanMcpToolRegistrar::class)->register($builder, $request);
        app(RestMcpToolRegistrar::class)->register($builder, $request);
        app(GenericMcpToolRegistrar::class)->register($builder, $request);
        app(FileTransferMcpToolRegistrar::class)->register($builder, $request);
        app(SshMcpToolRegistrar::class)->register($builder, $request);
        app(TargetBatchMcpToolRegistrar::class)->register($builder, $request);

        app(DiscoveryMcpToolRegistrar::class)->register($builder, $request);

        $server = $builder->build();

        $host = parse_url((string) config('oauth.resource'), PHP_URL_HOST);
        if (! is_string($host) || $host === '') {
            $observation->rejected($request, 503, 'resource_host_misconfigured');

            return new Response('Gateway MCP resource host is misconfigured.', 503);
        }

        $psrRequest = (new PsrHttpFactory)->createRequest($request);
        $transport = new StreamableHttpTransport(
            request: $psrRequest,
            middleware: [
                new CorsMiddleware,
                new DnsRebindingProtectionMiddleware([$host]),
            ],
            maxBodyBytes: max(1024, (int) config('oauth.mcp.max_body_bytes')),
        );
        $psrResponse = $server->run($transport);
        $response = (new HttpFoundationFactory)->createResponse($psrResponse, true);
        $observation->finish($request, $psrResponse);

        return $response;
    }
}
