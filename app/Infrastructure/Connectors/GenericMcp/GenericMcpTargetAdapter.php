<?php

namespace App\Infrastructure\Connectors\GenericMcp;

use App\Application\Targets\TargetCheckEvidence;
use App\Application\Targets\TargetConfigurationRevision;
use App\Application\Targets\TargetConnectorAdapter;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetConnectorResult;
use App\Application\Targets\TargetEndpointPreflight;
use App\Application\Targets\TargetEnrollmentPreflight;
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
use App\Models\User;
use App\Support\CorrelationId;
use Closure;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use RuntimeException;

final readonly class GenericMcpTargetAdapter implements TargetConnectorAdapter, TargetEnrollmentPreflight, TargetPublicMetadataContributor
{
    public function __construct(
        private OutboundTargetPolicy $policy,
        private TargetEndpointPreflight $preflightService,
        private GenericMcpTargetVault $vault,
        private GenericMcpClient $client,
        private TargetTransportBinding $bindings,
        private ActivityRecorder $activity,
    ) {}

    public function type(): string
    {
        return GenericMcpTargetConfig::TYPE;
    }

    public function registrationRules(): array
    {
        return [
            'mcp_endpoint_url' => ['required', 'string', 'url:https', 'max:2048'],
            'mcp_auth_mode' => ['required', 'in:bearer,none'],
            'mcp_bearer_token' => ['required_if:mcp_auth_mode,bearer', 'nullable', 'string'],
        ];
    }

    public function preflightRules(): array
    {
        return ['mcp_endpoint_url' => ['required', 'string', 'url:https', 'max:2048']];
    }

    public function preflight(array $input): TargetPreflightResult
    {
        try {
            return $this->preflightService->publicHttpsOrigin((string) $input['mcp_endpoint_url'], 2048, 'mcp_endpoint_url');
        } catch (UnsafeOutboundTarget|OutboundRequestException) {
            throw new TargetConnectorFailure(__('MCP endpoint preflight failed. Check the public HTTPS endpoint and DNS.'),
                'mcp_endpoint_url', 'unsafe_target');
        }
    }

    public function registrationRequiresPassword(array $input): bool
    {
        // The existing credential enrollment confirmation is reused; no
        // extra confirmation is introduced for a credential-free direct Target.
        return ($input['mcp_auth_mode'] ?? 'bearer') === 'bearer';
    }

    public function register(array $input, ?User $creator = null, ?Closure $authorize = null): Target
    {
        [$endpoint, $mode, $token] = $this->configurationInput($input);
        if ($mode === 'bearer' && $token === '') {
            $this->missingToken();
        }
        try {
            return DB::transaction(function () use ($input, $creator, $authorize, $endpoint, $mode, $token): Target {
                $this->admit($authorize);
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
                    'auth_mode' => $mode, 'binding_id' => (string) Str::ulid(),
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
            'mcp_endpoint_url' => ['required', 'string', 'url:https', 'max:2048'],
            'mcp_auth_mode' => ['required', 'in:bearer,none'],
            'mcp_bearer_token' => ['nullable', 'string'],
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
        ], $credential?->authorityFingerprint());
    }

    public function updateConfiguration(Target $target, array $input, ?Closure $authorize = null): TargetConnectorResult
    {
        [$endpoint, $mode, $token] = $this->configurationInput($input);
        DB::transaction(function () use ($target, $input, $authorize, $endpoint, $mode, $token): void {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $this->admit($authorize);
            $config = $this->config($locked);
            $credential = GenericMcpTargetConfig::credential($locked);
            if (! hash_equals($this->revision($locked, $config, $credential), (string) $input['configuration_revision'])) {
                throw new TargetConnectorFailure(__('Target configuration changed. Reload before editing.'), 'configuration_revision', 'target_changed');
            }
            $changed = $config->endpoint_url !== $endpoint || $config->auth_mode !== $mode;
            if ($mode === 'bearer' && $token === '' && ($changed || $credential === null)) {
                $this->missingToken();
            }
            if (! $changed && $token === '') {
                return;
            }

            $config->forceFill(['endpoint_url' => $endpoint, 'auth_mode' => $mode, 'binding_id' => (string) Str::ulid()])->save();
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
        return $this->test($target, $authorize);
    }

    public function reconnect(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        return $this->test($target, $authorize);
    }

    public function disconnect(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        DB::transaction(function () use ($target, $authorize): void {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $this->admit($authorize);
            $config = $this->config($locked);
            GenericMcpTargetConfig::credential($locked)?->delete();
            $config->forceFill(['binding_id' => (string) Str::ulid()])->save();
            $this->resetVerification($locked);
            $this->activity->recordRequired(CorrelationId::current(), 'generic-mcp-target-disconnect', 'success', $locked);
        });

        return new TargetConnectorResult(statusMessage: __('MCP Target disconnected. Any stored bearer token was removed locally; this does not revoke it at the remote server.'));
    }

    public function test(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        $authorize ??= static fn (): bool => true;
        [$snapshot, $config, $credential, $attempt] = DB::transaction(function () use ($target, $authorize): array {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $this->admit($authorize);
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

    public function hasPendingDeletion(Target $target): bool
    {
        return false;
    }

    public function publicMetadata(array $targets): array
    {
        return GenericMcpTargetConfig::query()->whereIn('target_record_id', array_map(
            static fn (Target $target): string => (string) $target->getKey(), $targets))
            ->get()->mapWithKeys(static fn (GenericMcpTargetConfig $config): array => [
                $config->target_record_id => ['mcp_auth_mode' => $config->auth_mode],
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
     * @return array{string,string,string}
     */
    private function configurationInput(array $input): array
    {
        try {
            // Full MCP endpoint, not an API base: preserve the exact path
            // (including a meaningful trailing slash).
            $endpoint = $this->policy->validate((string) $input['mcp_endpoint_url'])->url;
        } catch (UnsafeOutboundTarget|OutboundRequestException) {
            throw new TargetConnectorFailure(__('Enter a valid public HTTPS MCP endpoint without embedded credentials, query or fragment.'), 'mcp_endpoint_url', 'unsafe_target');
        }
        $mode = (string) $input['mcp_auth_mode'];
        if (! in_array($mode, ['bearer', 'none'], true)) {
            throw new TargetConnectorFailure(__('Select a supported MCP authentication mode.'), 'mcp_auth_mode', 'invalid_input');
        }
        $token = $mode === 'bearer' ? (string) ($input['mcp_bearer_token'] ?? '') : '';
        if ($token !== '' && ! GenericMcpTargetVault::validToken($token)) {
            throw new TargetConnectorFailure(__('Paste a valid bearer token without the Bearer prefix or whitespace.'), 'mcp_bearer_token', 'invalid_input');
        }

        return [$endpoint, $mode, $token];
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
