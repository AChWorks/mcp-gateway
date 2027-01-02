<?php

namespace App\Infrastructure\Http;

use App\Application\Operations\OperationalSettings;
use App\Infrastructure\Connectors\Relay\LocalSocks5Route;
use App\Infrastructure\Connectors\Relay\RelayEngine;
use App\Infrastructure\Http\Api\ApiWireParameters;
use App\Infrastructure\Http\Api\OpenApiRelayDownload;
use App\Support\OperationTiming;
use Closure;
use GuzzleHttp\Exception\ConnectException as GuzzleConnectException;
use GuzzleHttp\TransferStats;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\RequestException;
use Illuminate\Support\Facades\Http;
use Psr\Http\Message\RequestInterface;

final class SafeHttpClient
{
    // Default deployment-wide decoded body budget for ordinary buffered requests.
    public const DEFAULT_BUFFERED_MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

    /** Deployment-wide buffered response budget, separate from file streams. */
    public static function bufferedResponseCeilingBytes(): int
    {
        $configured = (int) config('bridge.http.buffered_max_response_bytes', self::DEFAULT_BUFFERED_MAX_RESPONSE_BYTES);

        return $configured > 0 ? max(1024, $configured) : self::DEFAULT_BUFFERED_MAX_RESPONSE_BYTES;
    }

    public function __construct(
        private readonly OutboundTargetPolicy $targets,
        private readonly OperationalSettings $settings,
        private readonly RelayEngine $relays,
    ) {}

    public function forWebEndpoint(string $url, bool $verifyCertificate = true): self
    {
        return new self($this->targets->forWebEndpoint($url, $verifyCertificate), $this->settings, $this->relays);
    }

    /** @param array<string, string> $headers */
    public function get(string $url, array $headers = [], ?LocalSocks5Route $relay = null, ?Closure $beforeDispatch = null): SafeHttpResponse
    {
        return $this->send('GET', $url, $headers, [], 'none', relay: $relay, beforeDispatch: $beforeDispatch);
    }

    /** OAuth-specific destination; the provider must supply an exact current binding fence.
     *
     * @param  array<string,string>  $headers
     */
    public function getOAuth(OAuthEndpoint $endpoint, Closure $beforeDispatch, array $headers = [], ?LocalSocks5Route $relay = null, ?OutboundHttpBudget $budget = null): SafeHttpResponse
    {
        return $this->send('GET', $endpoint->url, $headers, [], 'none', relay: $relay,
            beforeDispatch: $beforeDispatch, budget: $budget, oauthEndpoint: $endpoint);
    }

    /**
     * @param  array<string,scalar|null>  $form
     * @param  array<string,string>  $headers
     */
    public function postOAuthForm(OAuthEndpoint $endpoint, array $form, Closure $beforeDispatch, array $headers = [], ?LocalSocks5Route $relay = null, ?OutboundHttpBudget $budget = null, ?OperationTiming $timing = null): SafeHttpResponse
    {
        $endpoint->assertNoConflictingQuery(array_merge(array_keys($form), [
            'client_id', 'client_secret', 'client_assertion', 'client_assertion_type',
            'grant_type', 'code', 'code_verifier', 'redirect_uri', 'resource',
            'refresh_token', 'token', 'token_type_hint', 'scope',
        ]));

        return $this->send('POST', $endpoint->url, $headers, $form, 'form', relay: $relay,
            beforeDispatch: $beforeDispatch, budget: $budget, oauthEndpoint: $endpoint, timing: $timing);
    }

    /**
     * @param  array<string,mixed>  $json
     * @param  array<string,string>  $headers
     */
    public function postOAuthJson(OAuthEndpoint $endpoint, array $json, Closure $beforeDispatch, array $headers = [], ?LocalSocks5Route $relay = null, ?OutboundHttpBudget $budget = null): SafeHttpResponse
    {
        $endpoint->assertNoConflictingQuery(array_keys($json));

        return $this->send('POST', $endpoint->url, $headers, $json, 'json', relay: $relay,
            beforeDispatch: $beforeDispatch, budget: $budget, oauthEndpoint: $endpoint);
    }

    /**
     * On-demand API schema fetch has its own configurable JSON/YAML budget.
     *
     * @param  array<string,string>  $headers
     */
    public function getApiDocument(string $url, ?LocalSocks5Route $relay = null, ?Closure $beforeDispatch = null,
        array $headers = [], ?ApiWireParameters $query = null, ?OutboundHttpBudget $requestBudget = null): SafeHttpResponse
    {
        if ($relay !== null && $requestBudget !== null) {
            return OpenApiRelayDownload::run($requestBudget, fn (OutboundHttpBudget $remaining) => $this->fetchDocument(
                $url, $relay, $beforeDispatch, $headers, $query, $remaining,
            ));
        }

        return $this->fetchDocument($url, $relay, $beforeDispatch, $headers, $query, $requestBudget);
    }

    /** @param array<string,string> $headers */
    private function fetchDocument(string $url, ?LocalSocks5Route $relay, ?Closure $beforeDispatch,
        array $headers, ?ApiWireParameters $query, ?OutboundHttpBudget $requestBudget): SafeHttpResponse
    {
        $budget = (int) config('bridge.http.api_document_max_bytes', 2097152);

        try {
            return $this->send('GET', $url, $headers, [], 'none',
                min(self::bufferedResponseCeilingBytes(), max(1024, $budget)), relay: $relay,
                beforeDispatch: $beforeDispatch, query: $query ?? [], budget: $requestBudget, apiDocument: true);
        } catch (UnsafeOutboundTarget $exception) {
            throw new OutboundRequestException('unsafe_target', 'OpenAPI URL rejected by outbound policy.', [
                ...$exception->diagnostics(),
                'openapi_timeout_seconds' => $requestBudget?->requestSeconds,
            ], true);
        } catch (OutboundRequestException $exception) {
            if (! in_array($exception->reason, ['network_failure', 'tls_failure', 'unsafe_redirect'], true)) {
                throw $exception;
            }
            $redirect = $exception->reason === 'unsafe_redirect';
            throw new OutboundRequestException($exception->reason, $exception->getMessage(), [
                'openapi_timeout_seconds' => $requestBudget?->requestSeconds,
                'failure_origin' => $redirect ? 'downstream_http' : 'gateway_transport',
                'failure_stage' => $redirect ? 'remote_http' : 'response_transfer',
                ...$exception->details,
            ], $exception->preDispatch);
        }
    }

    /** The connector has selected its saved read-only probe, not an operation-supplied URL.
     * @param  array<string,string>  $headers
     */
    public function getRegisteredProbe(string $url, OutboundHttpBudget $budget, ApiWireParameters $query, array $headers = [], ?LocalSocks5Route $relay = null, ?Closure $beforeDispatch = null): SafeHttpResponse
    {
        return $this->send('GET', $url, $headers, [], 'none', relay: $relay, query: $query,
            beforeDispatch: $beforeDispatch, budget: $budget, registeredEndpoint: true);
    }

    /** Only the allowlisted ChatGPT file origin may include signed queries. */
    public function getChatgptFile(string $url, int $maxBytes): SafeHttpResponse
    {
        return $this->send('GET', $url, [], [], 'none', $maxBytes, null, true);
    }

    /**
     * Stream one allowlisted host file into the caller-owned, bounded private spool.
     * Unlike the normal JSON response path, the body is never materialized as a string.
     * The caller must close its spool, validate the status, byte count and SHA-256.
     *
     * @param  resource  $sink
     */
    public function streamChatgptFile(string $url, int $maxBytes, mixed $sink, int $timeoutSeconds, ?Closure $beforeDispatch = null, ?int $deadlineNs = null): SafeHttpResponse
    {
        if (! is_resource($sink) || $maxBytes < 1 || $timeoutSeconds < 1) {
            throw new OutboundRequestException('file_staging_unavailable', 'Private file staging is unavailable.');
        }

        // Preserve the existing source request/connect profile while
        // inheriting the compound caller's monotonic deadline (if supplied).
        $budget = new OutboundHttpBudget(
            min($this->settings->httpTimeoutsSeconds()['connect'], $timeoutSeconds),
            $timeoutSeconds, $maxBytes, $deadlineNs,
        );

        return $this->send('GET', $url, [], [], 'none', $maxBytes, null, true, $sink, beforeDispatch: $beforeDispatch, budget: $budget);
    }

    /**
     * @param  array<string, scalar|null>  $form
     * @param  array<string, string>  $headers
     */
    public function postForm(string $url, array $form, array $headers = [], ?LocalSocks5Route $relay = null, ?Closure $beforeDispatch = null): SafeHttpResponse
    {
        return $this->send('POST', $url, $headers, $form, 'form', relay: $relay, beforeDispatch: $beforeDispatch);
    }

    /**
     * @param  array<string, mixed>|string  $json  Connector-owned values or a validated serialized JSON message.
     * @param  array<string, string>  $headers
     */
    public function postJson(string $url, array|string $json, array $headers = [], ?int $responseLimitBytes = null, ?OperationTiming $timing = null, ?LocalSocks5Route $relay = null, ?Closure $beforeDispatch = null, ?OutboundHttpBudget $budget = null, ?PrivateMcpHttpRoute $privateRoute = null, bool $registeredMcpEndpoint = false): SafeHttpResponse
    {
        if (is_string($json) && ! json_validate($json)) {
            throw new OutboundRequestException('invalid_input', 'Prepared JSON request is invalid.', [], true);
        }

        return $this->send('POST', $url, $headers, $json, is_string($json) ? 'raw_body' : 'json', $responseLimitBytes, $timing,
            relay: $relay, rawContentType: is_string($json) ? 'application/json' : null, beforeDispatch: $beforeDispatch,
            budget: $budget, privateRoute: $privateRoute, registeredEndpoint: $registeredMcpEndpoint);
    }

    /**
     * Authenticated, fixed-destination REST transport for connector-owned
     * requests with provider-defined content types. No request header or
     * destination here comes from an MCP caller without connector validation.
     *
     * @param  array<string,string>  $headers
     * @param  array<string,mixed>|ApiWireParameters  $query
     * @param  array<string,scalar|list<scalar>>|null  $formFields
     * @param  list<array{name:string,contents:string,filename?:string,headers?:array<string,string>}>|null  $multipartParts
     */
    public function requestApi(
        string $method, string $url, OutboundHttpBudget $budget, array $headers = [], array|ApiWireParameters $query = [],
        ?string $rawBody = null, ?string $contentType = null,
        ?array $formFields = null, ?array $multipartParts = null, ?LocalSocks5Route $relay = null, ?Closure $beforeDispatch = null,
    ): SafeHttpResponse {
        if (preg_match('/^[A-Z][A-Z0-9-]*$/D', $method) !== 1 || in_array($method, ['CONNECT', 'TRACE'], true)) {
            throw new OutboundRequestException('invalid_input', 'Unsupported outbound HTTP method.', [], true);
        }
        $variants = (int) ($rawBody !== null) + (int) ($formFields !== null) + (int) ($multipartParts !== null);
        if ($variants > 1 || ($contentType !== null && $rawBody === null)
            || ($rawBody !== null && ($contentType === null || trim($contentType) === ''))) {
            throw new OutboundRequestException('invalid_input', 'API request body format is invalid.', [], true);
        }

        $format = $multipartParts !== null ? 'multipart'
            : ($formFields !== null ? 'form' : ($rawBody !== null ? 'raw_body' : 'none'));
        $payload = $multipartParts ?? $formFields ?? $rawBody ?? [];

        // The API connector supplies its existing response budget along
        // with its time profile. send() still enforces the shared ceiling.
        return $this->send($method, $url, $headers, $payload, $format,
            relay: $relay, query: $query, rawContentType: $contentType, beforeDispatch: $beforeDispatch, budget: $budget, apiOperation: true);
    }

    /** @param array<string, string> $headers */
    public function delete(string $url, array $headers = [], ?OperationTiming $timing = null, ?LocalSocks5Route $relay = null, ?Closure $beforeDispatch = null, ?OutboundHttpBudget $budget = null, ?PrivateMcpHttpRoute $privateRoute = null, bool $registeredMcpEndpoint = false): SafeHttpResponse
    {
        return $this->send('DELETE', $url, $headers, [], 'none', null, $timing, relay: $relay, beforeDispatch: $beforeDispatch, budget: $budget, privateRoute: $privateRoute, registeredEndpoint: $registeredMcpEndpoint);
    }

    /**
     * @param  array<string, string>  $headers
     * @param  array<string, mixed>|string  $payload
     * @param  'none'|'form'|'json'|'raw_body'|'multipart'  $format
     * @param  array<string,mixed>|ApiWireParameters  $query
     */
    private function send(string $method, string $url, array $headers, array|string $payload, string $format, ?int $responseLimitBytes = null, ?OperationTiming $timing = null, bool $chatgptFile = false, mixed $fileSink = null, ?LocalSocks5Route $relay = null, array|ApiWireParameters $query = [], ?string $rawContentType = null, ?Closure $beforeDispatch = null, ?OutboundHttpBudget $budget = null, ?PrivateMcpHttpRoute $privateRoute = null, ?OAuthEndpoint $oauthEndpoint = null, bool $apiDocument = false, bool $registeredEndpoint = false, bool $apiOperation = false): SafeHttpResponse
    {
        // Existing connector calls retain their operational settings exactly.
        // A new connector supplies its own budget instead of inheriting WP policy.
        $network = $budget === null ? $this->settings->httpTimeoutsSeconds() : [
            'connect' => $budget->connectSeconds,
            'request' => $budget->requestSeconds,
        ];
        $connectTimeout = $network['connect'];
        $requestTimeout = $network['request'];
        $startedNs = hrtime(true);
        if ($requestTimeout > intdiv(PHP_INT_MAX - $startedNs, 1_000_000_000)) {
            throw new OutboundRequestException('runtime', 'Outbound request timeout configuration is invalid.', [], true);
        }
        $deadlineNs = $startedNs + $requestTimeout * 1_000_000_000;
        if ($budget?->deadlineNs !== null) {
            $deadlineNs = min($deadlineNs, $budget->deadlineNs);
        }
        $this->remainingRequestSeconds($deadlineNs);

        // DNS and HTTPS share one request lifetime; inspect all A+AAAA records
        // before selecting the numeric, TLS-validated destination.
        $dnsStarted = $timing?->stamp() ?? 0;
        try {
            $privateSocket = null;
            $target = null;
            if ($privateRoute !== null) {
                if ($chatgptFile || $relay !== null || ! extension_loaded('curl') || ! defined('CURLOPT_UNIX_SOCKET_PATH')) {
                    throw new OutboundRequestException('native_ssh_forward_unavailable', 'Private MCP forwarding is unavailable.', [], true);
                }
                $privateSocket = $privateRoute->socketFor($url);
            } else {
                $target = match (true) {
                    $oauthEndpoint !== null => $this->targets->validateOAuthEndpoint($oauthEndpoint, $deadlineNs),
                    $chatgptFile => $this->targets->validateChatgptFileUrl($url, $deadlineNs),
                    $apiDocument => $this->targets->validateApiDocumentUrl($url, 2048, $deadlineNs),
                    $registeredEndpoint => $this->targets->validateRegisteredEndpointUrl($url, 2048, $deadlineNs),
                    $apiOperation => $this->targets->validateApiOperationUrl($url, $deadlineNs),
                    default => $this->targets->validate($url, 2048, $deadlineNs),
                };
            }
            $destination = $target === null ? $url : $target->url;
        } finally {
            $timing?->finish('dns_policy_ms', $dnsStarted);
        }
        $remainingSeconds = $this->remainingRequestSeconds($deadlineNs);
        $requestedBytes = $responseLimitBytes ?? $budget->responseBytes ?? $this->settings->responseLimitBytes(false);
        // The deployment-wide bound applies to all ordinary buffered responses.
        // A file sink has a separate finite caller-authorized whole-file budget.
        $maxBytes = $fileSink === null
            ? min(self::bufferedResponseCeilingBytes(), max(1024, $requestedBytes))
            : max(1, $requestedBytes);
        // FileParams must have ONE caller-owned bounded spool. Sending into
        // an intermediate BoundedResponseBody spool and copying later would
        // double temporary disk usage before the WP capacity ledger notices.
        $responseBody = new BoundedResponseBody($maxBytes, $fileSink);

        try {
            if ($relay !== null && ! extension_loaded('curl')) {
                throw new OutboundRequestException('runtime', 'Validated SOCKS5 routing requires the cURL transport.', [], true);
            }

            // Guzzle's cURL handler forbids raw CURLOPT_PROXYTYPE and
            // CURLOPT_NOPROXY; its scheme-prefixed proxy option controls both
            // and overrides ambient NO_PROXY (verified against real handler).
            $curlOptions = [];
            if ($privateSocket !== null) {
                $curlOptions[CURLOPT_UNIX_SOCKET_PATH] = $privateSocket;
            } elseif ($target !== null && filter_var($target->host, FILTER_VALIDATE_IP) === false) {
                if (! defined('CURLOPT_RESOLVE')) {
                    throw new OutboundRequestException('runtime', 'Secure outbound DNS pinning is unavailable.', [], true);
                }

                $resolveAddress = str_contains($target->pinnedAddress(), ':')
                    ? '['.$target->pinnedAddress().']'
                    : $target->pinnedAddress();
                $curlOptions[CURLOPT_RESOLVE] = [$target->host.':'.$target->port.':'.$resolveAddress];
            }

            // The registered routing query is part of its exact
            // URL. Guzzle's query option replaces an existing query, so merge
            // only the connector-owned authentication slots here.
            $wireQuery = $query instanceof ApiWireParameters ? $query->wire() : $query;
            if (($apiDocument || $registeredEndpoint) && $query instanceof ApiWireParameters && str_contains($destination, '?')) {
                [$documentBase, $fixedQuery] = explode('?', $destination, 2);
                $destination = $documentBase.'?'.$query->appendToRegisteredQuery($fixedQuery, probe: ! $apiDocument);
                $wireQuery = '';
            }
            // Laravel may replace a failed 4xx/5xx transfer with a RequestException,
            // losing the cURL error code. Retain only the numeric transport evidence.
            $documentStatus = null;
            $documentError = null;
            $request = Http::withOptions([
                'allow_redirects' => false,
                ...($wireQuery === [] || $wireQuery === '' ? [] : ['query' => $wireQuery]),
                'verify' => $chatgptFile || $privateSocket !== null || $this->targets->verifiesCertificate($destination),
                // Never transparently decompress an opaque signed-file byte stream.
                ...($fileSink === null ? [] : ['decode_content' => false]),
                'proxy' => $relay?->httpProxyUri() ?? '',
                'progress' => [$responseBody, 'progress'],
                'sink' => $responseBody->stream(),
                ...($curlOptions === [] ? [] : ['curl' => $curlOptions]),
                ...($timing === null && ! $apiDocument ? [] : [
                    'on_stats' => static function (TransferStats $stats) use ($timing, $apiDocument, &$documentStatus, &$documentError): void {
                        $timing?->curlStats($stats->getHandlerStats());
                        if ($apiDocument) {
                            $documentStatus = $stats->getHandlerStat('http_code');
                            $documentError = $stats->getHandlerErrorData();
                        }
                    },
                ]),
            ])
                ->connectTimeout(min($connectTimeout, $remainingSeconds))
                ->timeout($remainingSeconds)
                ->withHeaders([
                    ...(array_filter(array_keys($headers), static fn (string $name): bool => strcasecmp($name, 'Accept') === 0) === []
                        ? ['Accept' => $chatgptFile ? '*/*' : 'application/json'] : []),
                    ...($chatgptFile ? ['Accept-Encoding' => 'identity'] : []),
                    ...$headers,
                ]);

            // Laravel/Guzzle still serialize the payload and prepare its
            // PSR request inside send(). Use the supported request-local
            // middleware boundary after that work, before the transport,
            // rather than handing a stale relative timeout to the SDK.
            $request->withMiddleware(function (callable $handler) use (
                $deadlineNs, $connectTimeout, $beforeDispatch, $privateRoute, $privateSocket, $url, $timing, $relay,
            ): Closure {
                return function (RequestInterface $wire, array $options) use (
                    $handler, $deadlineNs, $connectTimeout, $beforeDispatch, $privateRoute, $privateSocket, $url, $timing, $relay,
                ) {
                    $this->remainingRequestSeconds($deadlineNs);
                    // Recheck exact authority and the selected route after
                    // preparation. Never hold a DB lock across remote I/O.
                    $beforeDispatch?->__invoke();
                    // A different SOCKS listener might own the port after
                    // restart. A proxy URL alone cannot prove its identity.
                    if ($relay?->generation !== null && ! $this->relays->ready($relay, $deadlineNs)) {
                        throw new OutboundRequestException('network_failure', 'The selected Relay is unavailable.', ['failure_stage' => 'relay_socks_connect'], true);
                    }
                    if ($privateRoute !== null && $privateRoute->socketFor($url) !== $privateSocket) {
                        throw new OutboundRequestException('native_ssh_forward_unavailable', 'Private MCP forward changed before dispatch.', [], true);
                    }
                    $remaining = $this->remainingRequestSeconds($deadlineNs);
                    $options['connect_timeout'] = min($connectTimeout, $remaining);
                    $options['timeout'] = $remaining;
                    $timing?->outboundCall();

                    return $handler($wire, $options);
                };
            });

            $httpStarted = $timing?->stamp() ?? 0;
            try {
                $response = match ($format) {
                    'raw_body' => $request->withBody((string) $payload, $rawContentType ?? 'application/octet-stream')
                        ->send($method, $destination),
                    'multipart' => $request->asMultipart()->send($method, $destination, ['multipart' => $payload]),
                    'form' => $method === 'POST'
                        ? $request->asForm()->post($destination, $payload)
                        : $request->asForm()->send($method, $destination, ['form_params' => $payload]),
                    'json' => $request->asJson()->post($destination, $payload),
                    default => match ($method) {
                        'POST' => $request->asForm()->post($destination, []),
                        'DELETE' => $request->delete($destination),
                        'GET' => $request->get($destination),
                        default => $request->send($method, $destination),
                    },
                };
            } catch (ConnectionException|RequestException $exception) {
                if ($responseBody->limitExceeded()) {
                    throw $this->oversize($maxBytes, $responseBody->limitPhase() ?? 'decoded_body', $responseBody->observedBytes());
                }

                if ($exception instanceof RequestException && ! $apiDocument) {
                    throw $exception;
                }
                if ($apiDocument && ($exception instanceof RequestException || $documentStatus >= 100)) {
                    $status = $exception instanceof RequestException ? $exception->response->status() : $documentStatus;
                    throw new OutboundRequestException('network_failure', 'OpenAPI response was incomplete.', [
                        'http_status' => $status,
                        'failure_stage' => $documentError === 28 ? 'request_timeout' : 'response_transfer',
                    ]);
                }

                // Guzzle appends the requested URI. Host and path text must never classify a transport failure.
                $message = preg_replace('~https?://\S+~i', '', $exception->getMessage()) ?? '';
                $timedOut = $documentError === 28 || preg_match('/cURL error 28\b/i', $message) === 1;
                $reason = ! $timedOut && preg_match('/(?:SSL|TLS|certificate|cURL error (?:35|51|60)\b)/i', $message) === 1
                    ? 'tls_failure' : 'network_failure';

                // The exact Guzzle cURL handler uses ConnectException
                // (including ConnectTimeoutException) only when the TCP/TLS
                // connection was never established. A token request could not
                // have reached its destination. Other transport failures may
                // occur after the request body was transmitted.
                $preDispatch = $exception->getPrevious() instanceof GuzzleConnectException;

                // Retain only a finite transport stage, never raw cURL text,
                // remote response, request headers, URLs or credentials.
                $stage = match (true) {
                    $timedOut => 'request_timeout',
                    $relay !== null && ($documentError === 97 || preg_match('/cURL error 97\b/i', $message) === 1) => 'relay_socks_connect',
                    preg_match('/(?:cURL error 6\\b|could not resolve)/i', $message) === 1 => 'dns_lookup',
                    $reason === 'tls_failure' => 'tls_handshake',
                    preg_match('/(?:cURL error 7\\b|connection refused|failed to connect)/i', $message) === 1 => 'tcp_connect',
                    preg_match('/(?:timed out|timeout)/i', $message) === 1 => 'request_timeout',
                    $preDispatch => 'connection_setup',
                    default => 'response_transfer',
                };

                throw new OutboundRequestException($reason, 'Remote endpoint could not be reached.', [
                    'failure_stage' => $stage,
                ], $preDispatch);
            } finally {
                $timing?->finish('http_transport_ms', $httpStarted);
            }

            if ($responseBody->limitExceeded()) {
                throw $this->oversize($maxBytes, $responseBody->limitPhase() ?? 'decoded_body', $responseBody->observedBytes());
            }

            $status = $response->status();
            if ($status >= 300 && $status < 400) {
                // A no-follow 3xx is still a genuine HTTP response from the
                // TLS-verified pinned peer. Only expose the numeric status:
                // never the untrusted Location header, body or original URL.
                // Consumers must continue to reject redirects by default.
                throw new OutboundRequestException('unsafe_redirect', 'Remote endpoint attempted an unsupported redirect.', [
                    'http_status' => $status,
                ]);
            }

            $psrResponse = $response->toPsrResponse();
            $lengthHeader = $psrResponse->getHeaderLine('Content-Length');
            // HEAD declares the size of the corresponding GET representation,
            // not a response body. The actual wire/decoded byte guard remains active.
            if ($method !== 'HEAD' && $lengthHeader !== '' && ctype_digit($lengthHeader) && (int) $lengthHeader > $maxBytes) {
                throw $this->oversize($maxBytes, 'content_length', (int) $lengthHeader);
            }

            if (is_resource($fileSink)) {
                // Guzzle wrote every decoded byte directly through our size
                // filter into the SAME caller-owned spool. It remains private
                // and is discarded by the caller if status/encoding/length
                // checks fail. No intermediate on-disk copy ever exists.
                if ($status !== 200) {
                    throw new OutboundRequestException('file_download_unavailable', 'The signed private file was not available.');
                }
                $encoding = strtolower($psrResponse->getHeaderLine('Content-Encoding'));
                if ($encoding !== '' && $encoding !== 'identity') {
                    throw new OutboundRequestException('unsupported_content_encoding', 'Compressed private file responses are unsupported.');
                }
                $received = $responseBody->decodedBytes();
                $stat = fstat($fileSink);
                // Some HTTP handlers rewind their sink when constructing a
                // PSR-7 response. Use fstat as the authoritative persisted
                // length and restore the caller's expected EOF cursor.
                if (! is_array($stat) || $stat['size'] !== $received
                    || fseek($fileSink, 0, SEEK_END) !== 0
                    || ftell($fileSink) !== $received) {
                    throw new OutboundRequestException('file_staging_unavailable', 'Private file staging could not be verified.');
                }
                if ($lengthHeader !== '' && (! ctype_digit($lengthHeader) || (int) $lengthHeader !== $received)) {
                    throw new OutboundRequestException('file_download_incomplete', 'Private file length did not match the response.');
                }
                if ($received > $maxBytes) {
                    throw $this->oversize($maxBytes, 'collected_body', $received);
                }

                return new SafeHttpResponse($status, $psrResponse->getHeaders(), '');
            }

            $stream = $responseBody->stream();
            if (! rewind($stream)) {
                throw new OutboundRequestException('network_failure', 'Remote response body could not be read.', ['failure_stage' => 'response_body']);
            }

            $body = stream_get_contents($stream);
            if ($body === false) {
                throw new OutboundRequestException('network_failure', 'Remote response body could not be read.', ['failure_stage' => 'response_body']);
            }

            if (strlen($body) > $maxBytes) {
                throw $this->oversize($maxBytes, 'collected_body', strlen($body));
            }

            return new SafeHttpResponse($status, $psrResponse->getHeaders(), $body);
        } finally {
            $responseBody->close();
        }
    }

    private function remainingRequestSeconds(int $deadlineNs): float
    {
        $remainingNs = $deadlineNs - hrtime(true);
        // The required cURL transport represents a positive timeout in
        // whole milliseconds. Guzzle rejects smaller positive values and
        // zero would disable the timeout. Neither round up nor restart it.
        if ($remainingNs < 1_000_000) {
            throw new OutboundRequestException('network_failure', 'Outbound request deadline expired before dispatch.', ['failure_stage' => 'deadline_before_dispatch'], true);
        }

        return $remainingNs / 1_000_000_000;
    }

    private function oversize(int $limitBytes, string $phase, ?int $observedBytes): OutboundRequestException
    {
        $details = ['limit_bytes' => $limitBytes, 'phase' => $phase,
            'failure_origin' => 'gateway_response', 'failure_stage' => 'response_body'];
        if ($observedBytes !== null) {
            $details['observed_bytes'] = $observedBytes;
        }

        return new OutboundRequestException(
            'response_too_large',
            'Remote response exceeded the configured size limit.',
            $details,
        );
    }
}
