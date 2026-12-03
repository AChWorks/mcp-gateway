<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Application\Targets\GenericMcpOAuthAccess;
use App\Application\Targets\IssuerBoundTargetOAuthCallbackHandler;
use App\Application\Targets\TargetCheckEvidence;
use App\Application\Targets\TargetConfigurationRevision;
use App\Application\Targets\TargetConnectorAdapter;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetConnectorResult;
use App\Application\Targets\TargetEndpointPreflight;
use App\Application\Targets\TargetEnrollmentPreflight;
use App\Application\Targets\TargetOAuthCallbackResult;
use App\Application\Targets\TargetOperationGate;
use App\Application\Targets\TargetPreflightResult;
use App\Application\Targets\TargetPublicMetadataContributor;
use App\Application\Targets\TargetTransportBinding;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\Relay\ConnectionRelayUnavailable;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\Mcp\OutboundMcpConnection;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\OAuth\DownstreamOAuthClientDocument;
use App\Infrastructure\OAuth\DownstreamOAuthLifecycle;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Infrastructure\OAuth\DownstreamOAuthStore;
use App\Models\User;
use App\Support\CorrelationId;
use Closure;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use InvalidArgumentException;
use RuntimeException;

final readonly class GenericMcpTargetAdapter implements IssuerBoundTargetOAuthCallbackHandler, TargetConnectorAdapter, TargetEnrollmentPreflight, TargetPublicMetadataContributor
{
    public function __construct(
        private OutboundTargetPolicy $policy,
        private TargetEndpointPreflight $preflightService,
        private GenericMcpTargetVault $vault,
        private GenericMcpClient $client,
        private TargetTransportBinding $bindings,
        private ActivityRecorder $activity,
        private PrivateMcpBinding $privateBinding,
    ) {}

    public function type(): string
    {
        return GenericMcpTargetConfig::TYPE;
    }

    public function registrationRules(): array
    {
        return $this->rules(true);
    }

    /** @return array<string,list<string>> */
    private function rules(bool $register): array
    {
        return [
            'mcp_transport' => ['nullable', 'in:https,ssh_subsystem,ssh_stdio,ssh_http'],
            'mcp_endpoint_url' => ['exclude_if:mcp_transport,ssh_subsystem,ssh_stdio', 'required', 'string', 'max:2048'],
            'mcp_auth_mode' => ['exclude_if:mcp_transport,ssh_subsystem,ssh_stdio', 'required', 'in:bearer,none,user_oauth'],
            'mcp_bearer_token' => ['exclude_if:mcp_transport,ssh_subsystem,ssh_stdio', ...($register ? ['required_if:mcp_auth_mode,bearer'] : []), 'nullable', 'string'],
            'mcp_ssh_target' => ['required_if:mcp_transport,ssh_subsystem,ssh_stdio,ssh_http', 'nullable', 'string', 'max:64'],
            'mcp_subsystem' => ['required_if:mcp_transport,ssh_subsystem', 'nullable', 'string'],
            'mcp_executable' => ['required_if:mcp_transport,ssh_stdio', 'nullable', 'string'],
            'mcp_arguments' => ['nullable', 'string'],
            'mcp_working_directory' => ['nullable', 'string'],
            'mcp_socket_kind' => ['required_if:mcp_transport,ssh_http', 'nullable', 'in:tcp,unix'],
            'mcp_remote_socket' => ['nullable', 'string'],
        ];
    }

    public function preflightRules(): array
    {
        return ['mcp_transport' => ['nullable', 'in:https,ssh_subsystem,ssh_stdio,ssh_http'],
            'mcp_endpoint_url' => ['required_unless:mcp_transport,ssh_subsystem,ssh_stdio,ssh_http', 'nullable', 'string', 'max:2048']];
    }

    public function preflight(array $input): TargetPreflightResult
    {
        if (($input['mcp_transport'] ?? 'https') !== 'https') {
            throw new TargetConnectorFailure(__('Private MCP uses the registered SSH Target. Register the service, then run Test connection.'), 'mcp_transport', 'private_mcp_preflight_not_applicable');
        }
        try {
            $result = $this->preflightService->publicHttpsOrigin((string) $input['mcp_endpoint_url'], 2048, 'mcp_endpoint_url');

            return new TargetPreflightResult($result->message, $result->limitation, $result->checkedSubject,
                [...$result->checkedFields, 'mcp_transport' => 'https']);
        } catch (UnsafeOutboundTarget|OutboundRequestException) {
            throw new TargetConnectorFailure(__('MCP endpoint preflight failed. Check the public HTTPS endpoint and DNS.'),
                'mcp_endpoint_url', 'unsafe_target');
        }
    }

    public function registrationRequiresPassword(array $input): bool
    {
        // The existing credential enrollment confirmation is reused; no
        // extra confirmation is introduced for a credential-free direct Target.
        return ($input['mcp_transport'] ?? 'https') !== 'https' || ($input['mcp_auth_mode'] ?? 'bearer') === 'bearer';
    }

    public function register(array $input, ?User $creator = null, ?Closure $authorize = null): Target
    {
        [$endpoint, $mode, $token, $service] = $this->configurationInput($input);
        if ($mode === 'bearer' && $token === '') {
            $this->missingToken();
        }
        try {
            return DB::transaction(function () use ($input, $creator, $authorize, $endpoint, $mode, $token, $service): Target {
                $this->admit($authorize);
                $private = $this->privateFields($service, $input, $creator);
                if ($service !== null && ! empty($input['connection_relay_id'])) {
                    throw new TargetConnectorFailure(__('Private MCP inherits its SSH Target route.'), 'connection_relay_id', 'private_mcp_route_conflict');
                }
                $target = Target::query()->forceCreate([
                    'target_id' => (string) $input['target_id'],
                    'display_name' => (string) $input['display_name'],
                    'ai_guidance' => $input['ai_guidance'] ?? null,
                    'connector_type' => $this->type(),
                    'created_by_user_id' => $creator?->getKey(),
                    'connection_state' => TargetConnectionState::Disconnected,
                ]);
                $this->bindings->onRegistration($target, $input['connection_relay_id'] ?? null);
                $config = GenericMcpTargetConfig::query()->create([
                    'target_record_id' => $target->getKey(), 'endpoint_url' => $endpoint,
                    'auth_mode' => $mode, 'binding_id' => (string) Str::ulid(), ...$private,
                ]);
                if ($mode === 'bearer') {
                    $this->saveToken($target, $config, $token);
                }
                $this->activity->recordRequired(CorrelationId::current(), 'generic-mcp-target-register', 'success', $target);

                return $target;
            });
        } catch (UniqueConstraintViolationException) {
            throw new TargetConnectorFailure(__('Target ID is already in use.'), 'target_id', 'invalid_input');
        } catch (ConnectionRelayUnavailable) {
            throw new TargetConnectorFailure(__('The selected Connection Relay is disabled or no longer exists.'), 'connection_relay_id', 'relay_unavailable');
        }
    }

    public function configurationRules(Target $target): array
    {
        return [
            'configuration_revision' => ['required', 'string', 'size:64', 'regex:/^[a-f0-9]{64}$/D'],
            ...$this->rules(false),
        ];
    }

    public function configurationRevision(Target $target): string
    {
        $config = $this->config($target);

        return $this->revision($target, $config, GenericMcpTargetConfig::credential($target));
    }

    private function revision(Target $target, GenericMcpTargetConfig $config, ?TargetCredential $credential): string
    {
        return TargetConfigurationRevision::make($target, [
            'endpoint' => $config->endpoint_url, 'auth_mode' => $config->auth_mode, 'binding_id' => $config->binding_id,
            'transport' => $config->transport, 'ssh_parent' => $config->ssh_target_record_id,
            'ssh_binding' => $config->ssh_binding, 'service_ciphertext' => $config->getRawOriginal('private_service'),
        ], $credential?->authorityFingerprint());
    }

    public function updateConfiguration(Target $target, array $input, ?Closure $authorize = null, ?User $actor = null): TargetConnectorResult
    {
        [$endpoint, $mode, $token, $service] = $this->configurationInput($input);
        DB::transaction(function () use ($target, $input, $authorize, $endpoint, $mode, $token, $service, $actor): void {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $this->admit($authorize);
            $config = $this->config($locked);
            $credential = GenericMcpTargetConfig::credential($locked);
            if (! hash_equals($this->revision($locked, $config, $credential), (string) $input['configuration_revision'])) {
                throw new TargetConnectorFailure(__('Target configuration changed. Reload before editing.'), 'configuration_revision', 'target_changed');
            }
            $private = $this->privateFields($service, $input, $actor);
            $changed = $config->endpoint_url !== $endpoint || $config->auth_mode !== $mode
                || $config->transport !== $private['transport'] || $config->ssh_target_record_id !== $private['ssh_target_record_id']
                || $config->ssh_binding !== $private['ssh_binding'] || $config->private_service !== $private['private_service'];
            if ($mode === 'bearer' && $token === '' && ($changed || $credential === null)) {
                $this->missingToken();
            }
            if (! $changed && $token === '') {
                return;
            }

            if ($service !== null && $locked->transportKind() !== 'direct') {
                // Changing from a public HTTPS Relay to an inherited route
                // retires the child's old independent route atomically.
                $this->bindings->change($locked, $this->bindings->revision($locked), null);
                $locked->refresh();
            }
            $config->forceFill(['endpoint_url' => $endpoint, 'auth_mode' => $mode,
                'binding_id' => (string) Str::ulid(), ...$private])->save();
            if ($mode === 'bearer') {
                $this->saveToken($locked, $config, $token, $credential);
            } else {
                $credential?->delete();
            }
            $this->resetVerification($locked);
            $this->activity->recordRequired(CorrelationId::current(), 'generic-mcp-target-configure', 'success', $locked);
        });

        return new TargetConnectorResult(statusMessage: __('MCP connection settings saved. Test the connection after changing its endpoint or authentication.'));
    }

    public function connect(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        $this->rejectPersonalTargetAction($target);

        return $this->test($target, $authorize);
    }

    public function reconnect(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        $this->rejectPersonalTargetAction($target);

        return $this->test($target, $authorize);
    }

    public function disconnect(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        $this->rejectPersonalTargetAction($target);
        DB::transaction(function () use ($target, $authorize): void {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $this->admit($authorize);
            $config = $this->config($locked);
            $this->rejectPersonalTargetAction($locked);
            GenericMcpTargetConfig::credential($locked)?->delete();
            $config->forceFill(['binding_id' => (string) Str::ulid()])->save();
            $this->resetVerification($locked);
            $this->activity->recordRequired(CorrelationId::current(), 'generic-mcp-target-disconnect', 'success', $locked);
        });

        return new TargetConnectorResult(statusMessage: __('MCP Target disconnected. Any stored bearer token was removed locally; this does not revoke it at the remote server.'));
    }

    public function test(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        $this->rejectPersonalTargetAction($target);
        $authorize ??= static fn (): bool => true;
        [$snapshot, $config, $credential, $attempt] = DB::transaction(function () use ($target, $authorize): array {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $this->admit($authorize);
            $this->rejectPersonalTargetAction($locked);
            if (TargetOperationGate::isPaused($locked)) {
                throw new TargetConnectorFailure(__('Resume Target operations before testing.'), reason: 'target_paused');
            }

            return [$locked, $this->config($locked), GenericMcpTargetConfig::credential($locked),
                TargetCheckEvidence::beginLocked($locked, TargetCheckEvidence::GENERIC_MCP)];
        });

        $failure = null;
        try {
            $this->client->using($snapshot, $config, $credential, $authorize,
                fn (OutboundMcpConnection $connection, Closure $guard): array => $this->client->page($connection, $guard),
                verification: true);
        } catch (OutboundMcpFailure $exception) {
            $failure = $exception;
        }
        try {
            DB::transaction(function () use ($snapshot, $config, $credential, $attempt, $authorize, $failure): void {
                $locked = Target::query()->whereKey($snapshot->getKey())->lockForUpdate()->firstOrFail();
                $this->admit($authorize);
                $this->client->assertBinding($snapshot, $config, $credential, true, false);
                if (! TargetCheckEvidence::isCurrentLocked($snapshot, $locked, TargetCheckEvidence::GENERIC_MCP, $attempt)) {
                    throw new TargetConnectorFailure(__('A newer MCP connection check or settings change superseded this result.'), reason: 'target_changed');
                }
                TargetCheckEvidence::recordLocked($locked, TargetCheckEvidence::GENERIC_MCP, $failure?->reason);
                $locked->forceFill([
                    'last_tested_at' => now(), 'last_error_code' => $failure?->reason,
                    'last_error_check_kind' => $failure === null ? null : TargetCheckEvidence::GENERIC_MCP,
                    ...($failure === null ? ['connection_state' => TargetConnectionState::Connected,
                        'connected_at' => $locked->connected_at ?? now()] : []),
                ])->save();
            });
        } catch (OutboundMcpFailure $exception) {
            $failure = $exception;
        }
        if ($failure !== null) {
            throw new TargetConnectorFailure(__('MCP connection check failed: :reason. Check the endpoint, authentication and diagnostic reference.', ['reason' => $failure->reason]),
                reason: $failure->reason, diagnostics: $failure->details);
        }

        return new TargetConnectorResult(statusMessage: __('MCP connection verified using live catalog discovery. No downstream tool was executed.'));
    }

    public function ownsOAuthState(string $stateHash): bool
    {
        return DB::table(DownstreamOAuthStore::FLOWS)
            ->join('targets', 'targets.id', '=', DownstreamOAuthStore::FLOWS.'.target_record_id')
            ->where('state_hash', $stateHash)->where('targets.connector_type', $this->type())
            ->whereNotNull(DownstreamOAuthStore::FLOWS.'.owner_user_id')->exists();
    }

    public function completeOAuthCallback(string $state, ?string $code, ?string $issuer, ?string $error): TargetOAuthCallbackResult
    {
        $actor = request()->user();
        $key = request()->route('issuerKey');
        if (! $actor instanceof User || ! is_string($key)) {
            throw new TargetConnectorFailure(__('The OAuth callback must match the initiating Gateway account and callback.'), reason: 'invalid_state');
        }
        $flow = DB::table(DownstreamOAuthStore::FLOWS)
            ->join('targets', 'targets.id', '=', DownstreamOAuthStore::FLOWS.'.target_record_id')
            ->where('state_hash', hash('sha256', $state))
            ->where('targets.connector_type', $this->type())->where(DownstreamOAuthStore::FLOWS.'.owner_user_id', $actor->getKey())
            ->first([DownstreamOAuthStore::FLOWS.'.target_record_id']);
        $target = $flow === null ? null : Target::query()->find($flow->target_record_id);
        if ($target === null || DownstreamOAuthProfile::forTarget($target)?->callback_key !== $key) {
            throw new TargetConnectorFailure(__('The OAuth callback does not match the initiating account or issuer.'), reason: 'invalid_state');
        }

        try {
            $guard = app(GenericMcpOAuthAccess::class)->guard($actor, $target);
            $binding = app(GenericMcpOAuth::class)->binding($target, $actor, $guard, true);
            app(DownstreamOAuthLifecycle::class)->complete($binding, $state, request()->session()->getId(),
                DownstreamOAuthClientDocument::redirectUri($key), $code, $issuer, $error);
        } catch (OutboundRequestException|UnsafeOutboundTarget $exception) {
            throw new TargetConnectorFailure(__('Account authorization did not complete. Open Your connection and check the current status.'), reason: $exception->reason);
        }

        return new TargetOAuthCallbackResult($target, __('Your account was connected.'), 'admin.targets.oauth-account');
    }

    public function oauthCallbackDiagnosticOperation(): string
    {
        return 'generic-mcp-oauth-callback';
    }

    public function hasPendingDeletion(Target $target): bool
    {
        return DB::table(DownstreamOAuthStore::FLOWS)->where('target_record_id', $target->getKey())
            ->where(fn ($query) => $query->whereNotNull('consumed_at')->orWhere('expires_at', '>', now()))->exists()
            || DB::table(DownstreamOAuthStore::REVOCATION_INTENTS)->where('target_record_id', $target->getKey())->exists()
            || DB::table(DownstreamOAuthStore::REFRESH_INTENTS)->where('target_record_id', $target->getKey())->exists()
            || (DownstreamOAuthProfile::forTarget($target)->encrypted_profile['state'] ?? null) === 'registration_pending';
    }

    private function rejectPersonalTargetAction(Target $target): void
    {
        if (GenericMcpTargetConfig::forTarget($target)?->auth_mode === 'user_oauth') {
            throw new TargetConnectorFailure(__('Use Your connection to manage your own OAuth account.'), reason: 'oauth_personal_connection_required');
        }
    }

    public function publicMetadata(array $targets): array
    {
        return GenericMcpTargetConfig::query()->whereIn('target_record_id', array_map(
            static fn (Target $target): string => (string) $target->getKey(), $targets))
            ->get()->mapWithKeys(static fn (GenericMcpTargetConfig $config): array => [
                $config->target_record_id => ['mcp_auth_mode' => $config->auth_mode,
                    ...($config->isPrivate() ? ['mcp_transport' => $config->transport] : [])],
            ])->all();
    }

    private function config(Target $target): GenericMcpTargetConfig
    {
        if ($target->connector_type !== $this->type() || ! ($config = GenericMcpTargetConfig::forTarget($target)) instanceof GenericMcpTargetConfig) {
            throw new TargetConnectorFailure(__('MCP Target configuration is unavailable.'), reason: 'target_changed');
        }

        return $config;
    }

    /** @param array<string,mixed> $input
     * @return array{string,string,string,?PrivateMcpService}
     */
    private function configurationInput(array $input): array
    {
        $transport = $input['mcp_transport'] ?? 'https';
        $service = null;
        if ($transport === 'https') {
            try {
                $endpoint = $this->policy->validate((string) ($input['mcp_endpoint_url'] ?? ''))->url;
            } catch (UnsafeOutboundTarget|OutboundRequestException) {
                throw new TargetConnectorFailure(__('Enter a valid public HTTPS MCP endpoint without embedded credentials, query or fragment.'), 'mcp_endpoint_url', 'unsafe_target');
            }
        } else {
            try {
                $service = match ($transport) {
                    'ssh_subsystem' => PrivateMcpService::subsystem((string) ($input['mcp_subsystem'] ?? '')),
                    'ssh_stdio' => PrivateMcpService::stdio((string) ($input['mcp_executable'] ?? ''),
                        $this->arguments($input['mcp_arguments'] ?? null), $input['mcp_working_directory'] ?? null),
                    'ssh_http' => PrivateMcpService::http((string) ($input['mcp_endpoint_url'] ?? ''),
                        ($input['mcp_socket_kind'] ?? 'tcp') === 'unix' ? (string) ($input['mcp_remote_socket'] ?? '') : null),
                    default => throw new InvalidArgumentException('Unsupported MCP transport.'),
                };
            } catch (InvalidArgumentException $exception) {
                throw new TargetConnectorFailure(__($exception->getMessage()), 'mcp_transport', 'invalid_input');
            }
            $endpoint = $service->endpoint ?? '';
        }
        $mode = $service !== null && $service->transport !== 'ssh_http' ? 'none' : (string) ($input['mcp_auth_mode'] ?? '');
        if (! in_array($mode, ['bearer', 'none', 'user_oauth'], true) || ($mode === 'user_oauth' && $service !== null)) {
            throw new TargetConnectorFailure(__('Select a supported MCP authentication mode.'), 'mcp_auth_mode', 'invalid_input');
        }
        $token = $mode === 'bearer' ? (string) ($input['mcp_bearer_token'] ?? '') : '';
        if ($token !== '' && ! GenericMcpTargetVault::validToken($token)) {
            throw new TargetConnectorFailure(__('Paste a valid bearer token without the Bearer prefix or whitespace.'), 'mcp_bearer_token', 'invalid_input');
        }

        return [$endpoint, $mode, $token, $service];
    }

    /** @return list<string> */
    private function arguments(mixed $text): array
    {
        if ($text === null || $text === '') {
            return [];
        }
        if (! is_string($text)) {
            throw new InvalidArgumentException('Invalid launcher arguments.');
        }
        $text = str_replace("\r\n", "\n", $text);
        if (str_ends_with($text, "\n")) {
            $text = substr($text, 0, -1);
        }

        return explode("\n", $text);
    }

    /** @param array<string,mixed> $input
     * @return array{transport:string,ssh_target_record_id:?string,ssh_binding:?string,private_service:?array<string,mixed>}
     */
    private function privateFields(?PrivateMcpService $service, array $input, ?User $actor): array
    {
        if ($service === null) {
            return ['transport' => 'https', 'ssh_target_record_id' => null, 'ssh_binding' => null, 'private_service' => null];
        }
        if (! $actor instanceof User) {
            throw new TargetConnectorFailure(__('Explicit authorization to configure the selected SSH Target and run SSH commands is required.'), 'mcp_ssh_target', 'private_mcp_parent_not_admitted');
        }
        try {
            $parent = $this->privateBinding->enroll($actor, (string) ($input['mcp_ssh_target'] ?? ''));
        } catch (OutboundMcpFailure $exception) {
            throw new TargetConnectorFailure(__('The selected SSH Target is unavailable or you cannot delegate a service from it.'), 'mcp_ssh_target', $exception->reason, $exception->details);
        }

        return ['transport' => $service->transport, 'ssh_target_record_id' => (string) $parent->target->getKey(),
            'ssh_binding' => $parent->fingerprint(), 'private_service' => $service->toArray()];
    }

    private function missingToken(): never
    {
        throw new TargetConnectorFailure(__('A bearer token is required for this endpoint and authentication mode.'), 'mcp_bearer_token', 'credential_unavailable');
    }

    private function admit(?Closure $authorize): void
    {
        if ($authorize !== null && ! $authorize()) {
            throw new TargetConnectorFailure(__('This action is unauthorized.'), reason: 'forbidden');
        }
    }

    private function saveToken(Target $target, GenericMcpTargetConfig $config, string $token, ?TargetCredential $credential = null): void
    {
        try {
            $sealed = $this->vault->seal($target, $config, $token);
        } catch (RuntimeException) {
            throw new TargetConnectorFailure(__('Gateway could not securely store this token. Check encryption diagnostics.'), 'mcp_bearer_token', 'credential_storage_failed');
        }
        if ($credential !== null) {
            $credential->supersedeAuthority($sealed);
        } else {
            TargetCredential::query()->create([
                'target_record_id' => $target->getKey(), 'connector_type' => $this->type(),
                'purpose' => GenericMcpTargetConfig::PURPOSE, 'encrypted_payload' => $sealed,
            ]);
        }
    }

    private function resetVerification(Target $locked): void
    {
        TargetCheckEvidence::invalidateLocked($locked, TargetCheckEvidence::GENERIC_MCP);
        $locked->forceFill(['connection_state' => TargetConnectionState::Disconnected,
            'last_tested_at' => null, 'connected_at' => null, 'last_error_code' => null, 'last_error_check_kind' => null])->save();
    }
}
