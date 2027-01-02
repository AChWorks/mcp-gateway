<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Application\Targets\SshTargetConnectionException;
use App\Application\Targets\TargetOperationGate;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\SshDirect\SshNativeProcess;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\PrivateMcpHttpRoute;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\SafeHttpResponse;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\Mcp\ExactMcpArguments;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpLineChannel;
use App\Infrastructure\Mcp\OutboundMcpTransport;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Infrastructure\OAuth\OAuthBearerChallenge;
use App\Models\User;
use App\Support\CorrelationId;
use Closure;
use Mcp\Schema\Wire\McpHeader;
use RuntimeException;
use stdClass;

/** Registered service binding over the shared outbound MCP wire/lifecycle. */
final readonly class GenericMcpClient
{
    public function __construct(
        private OutboundMcpTransport $transport,
        private GenericMcpTargetVault $vault,
        private ConnectionRelayRoutes $relays,
        private PrivateMcpBinding $privateBinding,
        private PrivateMcpNativeTransport $native,
        private GenericMcpOAuth $oauth,
        private DownstreamOAuthLifecycle $oauthLifecycle,
    ) {}

    private function reject(string $reason): never
    {
        throw new OutboundMcpFailure($reason, 'not_executed', 'admission',
            'The registered MCP Target binding or authorization is unavailable.',
            ['failure_origin' => 'gateway_admission', 'failure_stage' => 'admission', 'request_not_sent' => true]);
    }

    /**
     * A snapshot captures both absence and exact presence of a credential.
     * The caller owns the actor permission; this service owns the real
     * endpoint, connection, credential and route binding on every send.
     *
     * @template T
     *
     * @param  Closure():bool  $authorize
     * @param  callable(OutboundMcpConnection,Closure():void):T  $operation
     * @return T
     */
    public function using(Target $target, GenericMcpTargetConfig $config, ?TargetCredential $credential,
        Closure $authorize, callable $operation, bool $verification = false, ?User $actor = null): mixed
    {
        $this->admit($authorize);
        if ($config->auth_mode === 'user_oauth') {
            if ($actor === null || $credential !== null) {
                $this->reject('oauth_link_required');
            }

            return $this->usingOAuth($target, $config, $actor, $authorize, $operation);
        }
        $this->assertBinding($target, $config, $credential, $verification, false);
        try {
            $authorization = match ($config->auth_mode) {
                'none' => $credential === null ? null : throw new RuntimeException('Unexpected stored credential.'),
                'bearer' => $credential !== null ? 'Bearer '.$this->vault->open($target, $config, $credential)
                    : throw new RuntimeException('Missing bearer credential.'),
                default => throw new RuntimeException('Unsupported stored authentication mode.'),
            };
        } catch (RuntimeException) {
            $this->reject('credential_unavailable');
        }
        try {
            $relay = $config->isPrivate() ? null : $this->relays->httpRouteForTarget($target);
            $check = function (bool $cleanup) use ($target, $config, $credential, $authorize, $verification, $relay): void {
                if (! $cleanup && ! $authorize()) {
                    $this->reject('forbidden');
                }
                $this->assertBinding($target, $config, $credential, $verification, $cleanup);
                if (! $config->isPrivate()) {
                    $this->relays->httpRouteAtEpoch((string) $target->getKey(), (int) $target->transport_revision, $relay, true);
                }
            };
            $guard = static fn () => $check(false);
            $cleanup = static fn () => $check(true);
            $budget = $this->oauth->budget();
            $scope = implode(':', [$target->connector_type, $config->binding_id,
                $target->transport_revision, $credential?->dispatchFingerprint() ?? 'none']);
            if ($config->isPrivate()) {
                try {
                    $service = $config->service();
                } catch (\Throwable) {
                    $this->reject('private_mcp_binding_unavailable');
                }
                $parent = $this->privateBinding->current($config);

                return $this->native->using($parent, $service, $budget, $guard,
                    function (SshNativeProcess $process, ?string $forward, array $secrets) use ($target, $config, $authorization, $scope, $guard, $cleanup, $budget, $operation, $credential, $verification, $service): mixed {
                        if ($forward === null) {
                            $line = new OutboundMcpLineChannel($process->write(...), $process->read(...),
                                min($budget->responseBytes, SafeHttpClient::bufferedResponseCeilingBytes()), $budget->deadlineNs ?? throw new \LogicException('Missing MCP deadline.'));
                            $connection = new OutboundMcpConnection('', null, CorrelationId::current(), httpBudget: $budget,
                                line: $line, extraSecrets: $secrets);

                            return $this->transport->withLineConnection($connection, $guard,
                                static fn (OutboundMcpConnection $wire) => $operation($wire, $guard));
                        }
                        $connection = new OutboundMcpConnection($config->endpoint_url, $authorization, CorrelationId::current(),
                            httpBudget: $budget, allowCompletedSse: true, privateRoute: PrivateMcpHttpRoute::forService($service, $process),
                            extraSecrets: $secrets);

                        return $this->transport->withConnection($connection, (string) $target->getKey(), $scope.':'.$config->ssh_binding,
                            $guard, $cleanup, fn () => $this->assertBinding($target, $config, $credential, $verification, false),
                            static fn (OutboundMcpConnection $wire) => $operation($wire, $guard));
                    });
            }
            $connection = new OutboundMcpConnection($config->endpoint_url, $authorization,
                CorrelationId::current(), $relay, httpBudget: $budget, allowCompletedSse: true, verifyCertificate: $config->verify_tls);

            return $this->transport->withConnection($connection, (string) $target->getKey(), $scope,
                $guard, $cleanup,
                fn () => $this->assertBinding($target, $config, $credential, $verification, false),
                static fn (OutboundMcpConnection $wire) => $operation($wire, $guard));
        } catch (UnsafeOutboundTarget|OutboundRequestException $exception) {
            throw OutboundMcpTransport::transportFailure($exception, 'connection');
        } catch (SshTargetConnectionException $exception) {
            throw new OutboundMcpFailure($exception->reason, 'not_executed', 'transport',
                'The registered private SSH transport is unavailable.',
                ['failure_origin' => 'gateway_transport', 'failure_stage' => 'private_mcp_ssh', 'request_not_sent' => true, ...$exception->diagnostics], previous: $exception);
        }
    }

    /**
     * @template T
     *
     * @param  Closure():bool  $authorize
     * @param  callable(OutboundMcpConnection,Closure():void):T  $operation
     * @return T
     */
    private function usingOAuth(Target $target, GenericMcpTargetConfig $config, User $actor, Closure $authorize, callable $operation): mixed
    {
        try {
            $binding = $this->oauth->binding($target, $actor, $authorize);
            if ($config->binding_id !== $this->oauth->configuration($target)->binding_id) {
                $this->reject('target_changed');
            }
            $grant = $this->oauthLifecycle->ready($binding);
            $guard = fn () => $this->oauthLifecycle->assertGrant($binding, $grant);
            $scope = implode(':', [$target->connector_type, $config->binding_id, $target->transport_revision,
                $binding->scope->ownerUserId, $binding->bindingHash, $grant->credential->dispatchFingerprint()]);
            $secrets = array_values(array_filter([$grant->tokens->refreshToken(), $binding->registration->material()['client_secret']],
                static fn (?string $secret): bool => $secret !== null && $secret !== ''));
            $connection = new OutboundMcpConnection($config->endpoint_url, 'Bearer '.$grant->tokens->accessToken(),
                CorrelationId::current(), $binding->relay, httpBudget: $binding->budget, allowCompletedSse: true,
                verifyCertificate: $config->verify_tls, extraSecrets: $secrets, responseObserver: function (SafeHttpResponse $response) use ($binding, $grant): void {
                    if (! in_array($response->status, [401, 403], true)) {
                        return;
                    }
                    try {
                        $challenge = OAuthBearerChallenge::fromResponse($response, allowHttp: str_starts_with($binding->resource, 'http://'));
                    } catch (OutboundRequestException|UnsafeOutboundTarget) {
                        return; // preserve the original HTTP rejection
                    }
                    if ($challenge === null || ! (($response->status === 401 && $challenge->error === 'invalid_token')
                            || ($response->status === 403 && $challenge->error === 'insufficient_scope'))) {
                        return;
                    }
                    try {
                        $this->oauthLifecycle->observeChallenge($binding, $grant, $challenge);
                    } catch (\Exception) {
                        // The remote response already arrived. Never let a
                        // failed local observation become a pre-send result.
                    }
                    throw new OutboundMcpFailure(
                        $challenge->error === 'invalid_token' ? 'oauth_token_rejected' : 'oauth_scope_required',
                        'unknown', 'http', 'The downstream account authorization was rejected; no request was replayed.',
                        ['http_status' => $response->status, 'failure_origin' => 'downstream_http', 'failure_stage' => 'remote_http', 'request_not_sent' => false],
                    );
                });

            return $this->transport->withConnection($connection, (string) $target->getKey(), $scope,
                $guard, $guard, $guard, static fn (OutboundMcpConnection $wire) => $operation($wire, $guard));
        } catch (UnsafeOutboundTarget|OutboundRequestException $exception) {
            throw OutboundMcpTransport::transportFailure($exception, 'connection');
        }
    }

    /** @param Closure():bool $authorize */
    private function admit(Closure $authorize): void
    {
        if (! $authorize()) {
            $this->reject('forbidden');
        }
    }

    public function assertBinding(Target $target, GenericMcpTargetConfig $config, ?TargetCredential $credential,
        bool $verification, bool $cleanup): void
    {
        $fresh = Target::query()->find($target->getKey());
        $current = GenericMcpTargetConfig::forTarget($target);
        $key = GenericMcpTargetConfig::credential($target);
        if (! $fresh instanceof Target || $fresh->connector_type !== GenericMcpTargetConfig::TYPE
            || $target->connector_type !== GenericMcpTargetConfig::TYPE
            || (int) $fresh->transport_revision !== (int) $target->transport_revision
            || ! $current instanceof GenericMcpTargetConfig
            || $config->target_record_id !== (string) $target->getKey()
            || $current->binding_id !== $config->binding_id
            || ! $current->sameService($config)
            || $current->endpoint_url !== $config->endpoint_url || $current->auth_mode !== $config->auth_mode
            || $key?->dispatchFingerprint() !== $credential?->dispatchFingerprint()) {
            $this->reject('target_changed');
        }
        if (! $cleanup && TargetOperationGate::isPaused($fresh)) {
            $this->reject('target_paused');
        }
        if (! $verification && $fresh->getAttribute('connection_state') !== TargetConnectionState::Connected) {
            $this->reject('target_disconnected');
        }
        if ($config->isPrivate()) {
            if ($fresh->transportKind() !== 'direct') {
                $this->reject('private_mcp_route_conflict');
            }
            $this->privateBinding->current($config, $cleanup);
        }
    }

    /** @param array<string,mixed> $params
     * @param  Closure():void  $guard
     * @param  array<string,mixed>|null  $schema
     * @param  (Closure(string,stdClass):void)|null  $observeMessage
     * @return array<string,mixed>
     */
    public function request(OutboundMcpConnection $connection, Closure $guard, string $method,
        array $params = [], ?array $schema = null, ?Closure $observeMessage = null, ?ExactMcpArguments $exactArguments = null): array
    {
        $id = bin2hex(random_bytes(8));
        $errorJson = null;
        $observe = static function (string $json, stdClass $wire) use (&$errorJson, $observeMessage): void {
            if (property_exists($wire, 'error')) {
                $errorJson = $json;
            }
            $observeMessage?->__invoke($json, $wire);
        };
        if ($connection->line !== null) {
            $wire = $connection->line->exchange($connection->protocol, $method, $params, $id, $guard, $observe, $exactArguments)
                ?? throw new OutboundMcpFailure('stdio_response_incomplete', 'unknown', 'response', 'Missing downstream MCP response.');
            if (property_exists($wire, 'error')) {
                throw $this->transport->rpcFailure(null, $connection, $wire->error, messageJson: $errorJson);
            }

            return get_object_vars($wire->result);
        }
        $response = $this->transport->post($connection, $method, $params, $id, $guard, toolSchema: $schema, exactArguments: $exactArguments);
        $this->transport->requireHttpSuccess($response, $connection, $id);
        $wire = $this->transport->decode($response, $id, $connection->protocol, allowCompletedSse: $connection->allowCompletedSse, observeMessage: $observe);
        if (property_exists($wire, 'error')) {
            throw $this->transport->rpcFailure($response, $connection, $wire->error, messageJson: $errorJson);
        }

        return get_object_vars($wire->result);
    }

    /** @param Closure():void $guard
     * @param  (Closure(string,stdClass):void)|null  $observeMessage
     * @return array{tools:list<mixed>,next_cursor:?string}
     */
    public function page(OutboundMcpConnection $connection, Closure $guard, ?string $cursor = null, ?Closure $observeMessage = null): array
    {
        $result = $this->request($connection, $guard, 'tools/list', $cursor === null ? [] : ['cursor' => $cursor], observeMessage: $observeMessage);
        $tools = $result['tools'] ?? null;
        $next = $result['nextCursor'] ?? null;
        if (($connection->protocol->isModern() && ! OutboundMcpTransport::validCacheableResult($result))
            || ! is_array($tools) || ! array_is_list($tools)
            || ($next !== null && (! is_string($next) || $next === '' || preg_match('//u', $next) !== 1))) {
            throw new OutboundMcpFailure('invalid_catalog', 'unknown', 'response',
                'The downstream MCP catalog page is malformed.');
        }

        return ['tools' => $tools, 'next_cursor' => $next];
    }

    /**
     * Malformed entries remain visible as catalog evidence, but an invalid
     * wire schema cannot be used to mirror modern routing headers.
     */
    public function schemaProblem(mixed $tool, bool $modern): ?string
    {
        return $this->checkedSchema($tool, $modern)['problem'];
    }

    /** @return array{problem:?string,schema:?array<string,mixed>} */
    private function checkedSchema(mixed $tool, bool $modern): array
    {
        if (! $tool instanceof stdClass || ! is_string($tool->name ?? null) || $tool->name === ''
            || preg_match('//u', $tool->name) !== 1
            || ! ($tool->inputSchema ?? null) instanceof stdClass
            || ($tool->inputSchema->type ?? null) !== 'object') {
            return ['problem' => 'invalid_tool_schema', 'schema' => null];
        }
        if (! $modern) {
            // Legacy calls do not derive HTTP routing metadata from schemas.
            return ['problem' => null, 'schema' => null];
        }

        // The native decoder already validated the schema. The SDK needs
        // associative containers for annotation inspection, not a second
        // JSON serialization. Unrelated numeric constraints must not erase
        // valid tools or prevent checking their actual header annotations.
        $schema = array_map(self::nativeSchemaValue(...), get_object_vars($tool->inputSchema));

        return ['problem' => McpHeader::checkAnnotations($schema) === null ? null : 'invalid_header_annotation',
            'schema' => $schema];
    }

    private static function nativeSchemaValue(mixed $value): mixed
    {
        if ($value instanceof stdClass) {
            $value = get_object_vars($value);
        }

        return is_array($value) ? array_map(self::nativeSchemaValue(...), $value) : $value;
    }

    /** @param Closure():void $guard
     * @param  (Closure(?string,?stdClass,int,int):void)|null  $observeMatch
     */
    public function find(OutboundMcpConnection $connection, Closure $guard, string $name, ?Closure $observeMatch = null): stdClass
    {
        $cursor = null;
        $seen = [];
        do {
            $messageJson = null;
            $message = null;
            $observeMessage = $observeMatch === null ? null : static function (string $json, stdClass $wire) use (&$messageJson, &$message): void {
                $messageJson = $json;
                $message = $wire;
            };
            $page = $this->page($connection, $guard, $cursor, $observeMessage);
            $matches = array_filter($page['tools'],
                static fn (mixed $tool): bool => $tool instanceof stdClass && ($tool->name ?? null) === $name);
            if (count($matches) > 1) {
                throw new OutboundMcpFailure('ambiguous_tool_name', 'not_executed', 'catalog', 'The current catalog repeats the selected tool name.');
            }
            if ($matches !== []) {
                $index = array_key_first($matches);
                $observeMatch?->__invoke($messageJson, $message, $index, count($page['tools']));

                return $matches[$index];
            }
            $cursor = $page['next_cursor'];
            if ($cursor !== null) {
                $key = hash('sha256', $cursor);
                if (isset($seen[$key])) {
                    throw new OutboundMcpFailure('catalog_cursor_cycle', 'not_executed', 'catalog', 'The catalog cursor repeated before the tool was found.');
                }
                $seen[$key] = true;
            }
        } while ($cursor !== null);

        throw new OutboundMcpFailure('tool_not_found', 'not_executed', 'catalog', 'The exact tool is not in the current catalog.');
    }

    /** @param Closure():void $guard
     * @param  (Closure(string,stdClass):void)|null  $observeMessage
     * @return array<string,mixed>
     */
    public function call(OutboundMcpConnection $connection, Closure $guard, stdClass $tool, stdClass $arguments, ?Closure $observeMessage = null, ?ExactMcpArguments $exactArguments = null): array
    {
        $checked = $this->checkedSchema($tool, $connection->protocol->isModern());
        if ($checked['problem'] !== null) {
            throw new OutboundMcpFailure('unsupported_tool_schema', 'not_executed', 'input',
                'The selected downstream tool has an invalid schema or header annotation.');
        }
        $result = $this->request($connection, $guard, 'tools/call', [
            'name' => $tool->name, 'arguments' => $arguments,
        ], $checked['schema'], $observeMessage, $exactArguments);
        $this->transport->assertCompleteToolResult($result, $connection->protocol);

        return $result;
    }
}
