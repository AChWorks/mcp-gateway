<?php

namespace App\Infrastructure\Connectors\GenericRest;

use App\Application\Targets\IssuerBoundTargetOAuthCallbackHandler;
use App\Application\Targets\PersonalOAuthCallback;
use App\Application\Targets\RestOAuthAccess;
use App\Application\Targets\TargetCheckEvidence;
use App\Application\Targets\TargetConfigurationRevision;
use App\Application\Targets\TargetConnectorAdapter;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetConnectorResult;
use App\Application\Targets\TargetEndpointPreflight;
use App\Application\Targets\TargetEndpointReachability;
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
use App\Infrastructure\Http\Api\ApiHttpBudgets;
use App\Infrastructure\Http\Api\ApiHttpTransport;
use App\Infrastructure\Http\Api\ApiWireParameters;
use App\Infrastructure\Http\Api\OpenApiDocumentReferences;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\OutboundTargetPolicy;
use App\Infrastructure\Http\SafeHttpClient;
use App\Infrastructure\Http\UnsafeOutboundTarget;
use App\Infrastructure\OAuth\DownstreamOAuthGrantScope;
use App\Infrastructure\OAuth\DownstreamOAuthMachineGrant;
use App\Infrastructure\OAuth\DownstreamOAuthProfile;
use App\Infrastructure\OAuth\DownstreamOAuthStore;
use App\Models\User;
use App\Support\CorrelationId;
use Closure;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\UploadedFile;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use InvalidArgumentException;
use RuntimeException;

final readonly class GenericRestTargetAdapter implements IssuerBoundTargetOAuthCallbackHandler, TargetConnectorAdapter, TargetEndpointReachability, TargetEnrollmentPreflight, TargetPublicMetadataContributor
{
    public function __construct(
        private OutboundTargetPolicy $policy,
        private GenericRestTargetVault $vault,
        private GenericRestOAuth $oauth,
        private RestTargetAuthority $authority,
        private ApiHttpTransport $transport,
        private ApiHttpBudgets $budgets,
        private SafeHttpClient $http,
        private RestDocumentBundle $documents,
        private TargetEndpointPreflight $preflight,
        private TargetTransportBinding $bindings,
        private ActivityRecorder $activity,
    ) {}

    public function type(): string
    {
        return GenericRestTargetConfig::TYPE;
    }

    public function registrationRules(): array
    {
        return [
            'rest_base_url' => ['required', 'string', 'url:https'],
            'rest_auth_mode' => ['required', 'in:none,bearer,basic,api_key,user_oauth,client_credentials'],
            'rest_auth_secret' => ['nullable', 'string'],
            'rest_auth_username' => ['nullable', 'string'],
            'rest_key_location' => ['nullable', 'in:header,query,cookie'],
            'rest_key_name' => ['nullable', 'string'],
            'rest_extra_auth' => ['nullable', 'array'],
            'rest_extra_auth.*.mode' => ['nullable', 'in:api_key,bearer,basic'],
            'rest_extra_auth.*.location' => ['nullable', 'in:header,query,cookie'],
            'rest_extra_auth.*.name' => ['nullable', 'string'],
            'rest_extra_auth.*.username' => ['nullable', 'string'],
            'rest_extra_auth.*.secret' => ['nullable', 'string'],
            'rest_spec_url' => ['nullable', 'string', 'url:https'],
            'rest_spec_file' => ['nullable', 'file'],
            'rest_spec_entry' => ['nullable', 'string'],
            'rest_doc_auth_mode' => ['nullable', 'in:none,bearer,basic,api_key'],
            'rest_doc_auth_secret' => ['nullable', 'string'],
            'rest_doc_auth_username' => ['nullable', 'string'],
            'rest_doc_key_location' => ['nullable', 'in:header,query,cookie'],
            'rest_doc_key_name' => ['nullable', 'string'],
            'rest_spec_source' => ['required', 'in:none,url,upload'],
            'rest_reference_origins' => ['nullable', 'string'],
            'rest_probe_path' => ['nullable', 'string', 'starts_with:/'],
        ];
    }

    public function preflightRules(): array
    {
        return ['rest_base_url' => ['required', 'string', 'url:https']];
    }

    public function preflight(array $input): TargetPreflightResult
    {
        try {
            return $this->preflight->publicHttpsOrigin((string) $input['rest_base_url'], field: 'rest_base_url');
        } catch (UnsafeOutboundTarget|OutboundRequestException) {
            throw new TargetConnectorFailure(__('REST endpoint could not be validated. Check its registered HTTPS URL and DNS.'), 'rest_base_url', 'unsafe_target');
        }
    }

    public function registrationRequiresPassword(array $input): bool
    {
        return true;
    }

    public function configurationRules(Target $target): array
    {
        return ['configuration_revision' => ['required', 'string', 'size:64'], ...$this->registrationRules()];
    }

    public function register(array $input, ?User $creator = null, ?Closure $authorize = null): Target
    {
        $settings = $this->settings($input);
        $material = $this->material($input);
        try {
            return DB::transaction(function () use ($input, $creator, $authorize, $settings, $material): Target {
                $this->admit($authorize);
                $target = Target::query()->forceCreate([
                    'created_by_user_id' => $creator?->getKey(), 'target_id' => (string) $input['target_id'],
                    'display_name' => (string) $input['display_name'], 'ai_guidance' => $input['ai_guidance'] ?? null,
                    'connector_type' => $this->type(), 'connection_state' => TargetConnectionState::Disconnected,
                ]);
                $this->bindings->onRegistration($target, $input['connection_relay_id'] ?? null);
                $config = GenericRestTargetConfig::query()->create([
                    ...$settings, 'target_record_id' => $target->getKey(), 'binding_id' => (string) Str::ulid(),
                ]);
                if ($config->auth_mode !== 'none' && ! GenericRestOAuth::isOAuth($config->auth_mode)) {
                    $this->store($target, $config, $material, null);
                }
                $this->activity->recordRequired(CorrelationId::current(), 'rest-target-register', 'success', $target);

                return $target;
            });
        } catch (ConnectionRelayUnavailable) {
            throw new TargetConnectorFailure(__('The selected Connection Relay is unavailable.'), 'connection_relay_id', 'relay_unavailable');
        } catch (UniqueConstraintViolationException) {
            throw new TargetConnectorFailure(__('Target ID is already in use.'), 'target_id', 'invalid_input');
        }
    }

    public function configurationRevision(Target $target): string
    {
        $config = $this->authority->configuration($target);

        return $this->revision($target, $config, GenericRestTargetConfig::credential($target));
    }

    private function revision(Target $target, GenericRestTargetConfig $config, ?TargetCredential $credential): string
    {
        return TargetConfigurationRevision::make($target, [
            'binding_id' => $config->binding_id, 'base_url' => $config->base_url,
            'auth_mode' => $config->auth_mode, 'auth_options' => $config->auth_options,
            'catalog' => $config->catalogRevision(), 'probe_path' => $config->probe_path,
        ], $credential?->authorityFingerprint());
    }

    public function updateConfiguration(Target $target, array $input, ?Closure $authorize = null, ?User $actor = null): TargetConnectorResult
    {
        $settings = $this->settings($input, true);
        DB::transaction(function () use ($target, $input, $settings, $authorize): void {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $this->admit($authorize);
            $config = $this->authority->configuration($locked);
            $credential = GenericRestTargetConfig::credential($locked);
            if (! hash_equals($this->revision($locked, $config, $credential), (string) ($input['configuration_revision'] ?? ''))) {
                throw new TargetConnectorFailure(__('REST settings changed. Reload before saving.'), 'configuration_revision', 'target_changed');
            }
            if (($input['rest_spec_source'] ?? 'none') === 'upload'
                && ! array_key_exists('spec_document', $settings) && $config->spec_document === null) {
                throw new TargetConnectorFailure(__('Select the OpenAPI document to upload.'), 'rest_spec_file', 'invalid_input');
            }
            if ($settings['spec_url'] !== null && ! array_key_exists('document_auth', $settings)) {
                $previousDoc = $config->document_auth;
                if ($previousDoc === null || ($previousDoc['origin'] ?? null) !== OpenApiDocumentReferences::origin($settings['spec_url'])
                    || ($previousDoc['bindings'][0]['mode'] ?? null) !== ($input['rest_doc_auth_mode'] ?? 'none')
                    || (($input['rest_doc_auth_mode'] ?? '') === 'api_key'
                        && (($previousDoc['bindings'][0]['name'] ?? null) !== ($input['rest_doc_key_name'] ?? null)
                        || ($previousDoc['bindings'][0]['location'] ?? null) !== ($input['rest_doc_key_location'] ?? null)))) {
                    throw new TargetConnectorFailure(__('Changing the document authentication requires replacement credentials.'), 'rest_doc_auth_secret', 'credential_unavailable');
                }
            }
            $changedBase = $settings['base_url'] !== $config->base_url;
            $changedAuth = $settings['auth_mode'] !== $config->auth_mode || $settings['auth_options'] !== $config->auth_options;
            $changedProbe = $settings['probe_path'] !== $config->probe_path;
            $staticAuth = $settings['auth_mode'] !== 'none' && ! GenericRestOAuth::isOAuth($settings['auth_mode']);
            $hasReplacement = $staticAuth && is_string($input['rest_auth_secret'] ?? null) && $input['rest_auth_secret'] !== '';
            if ($staticAuth && ! $hasReplacement && array_filter((array) ($input['rest_extra_auth'] ?? []), static fn ($row): bool => is_array($row) && (! empty($row['mode']) || ! empty($row['secret']) || ! empty($row['name']) || ! empty($row['username'])))) {
                throw new TargetConnectorFailure(__('To replace additional credentials, enter the primary credential and complete replacement set.'), 'rest_auth_secret', 'invalid_input');
            }
            if ($settings['auth_mode'] !== 'none' && ! GenericRestOAuth::isOAuth($settings['auth_mode']) && ($changedBase || $changedAuth || $credential === null) && ! $hasReplacement) {
                throw new TargetConnectorFailure(__('Changing the API destination or authentication requires new credentials.'), 'rest_auth_secret', 'credential_unavailable');
            }
            if ($changedBase || $changedAuth || $hasReplacement) {
                $settings['binding_id'] = (string) Str::ulid();
            }
            if ($settings['auth_mode'] === 'none' || GenericRestOAuth::isOAuth($settings['auth_mode'])) {
                $credential?->delete();
            }
            if ($changedBase || $changedAuth) {
                DownstreamOAuthProfile::invalidateConfiguredRoute($locked);
                DownstreamOAuthGrantScope::forTarget($locked)->credentials(DownstreamOAuthMachineGrant::PURPOSE)->delete();
                // Leaving service authentication removes the obsolete
                // Target-owned registration. Personal grants remain
                // separately owned and locally recoverable by each user.
                $profile = DownstreamOAuthProfile::forTarget($locked);
                if ($settings['auth_mode'] !== 'client_credentials'
                    && $profile !== null && ($profile->encrypted_profile['mode'] ?? null) === 'client_credentials') {
                    $profile->delete();
                }
            }
            $config->forceFill($settings)->save();
            if ($config->auth_mode !== 'none' && ! GenericRestOAuth::isOAuth($config->auth_mode) && $hasReplacement) {
                $this->store($locked, $config, $this->material($input), $credential);
            }
            if ($changedBase) {
                TargetCheckEvidence::invalidateLocked($locked, TargetCheckEvidence::REST_HTTPS);
            }
            if ($changedBase || $changedAuth || $changedProbe || $hasReplacement) {
                $this->resetVerification($locked);
            }
            $this->activity->recordRequired(CorrelationId::current(), 'rest-target-configure', 'success', $locked);
        });

        return new TargetConnectorResult(statusMessage: __('REST connection settings saved.'));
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
            $config = $this->authority->configuration($locked);
            if ($config->auth_mode === 'user_oauth') {
                throw new TargetConnectorFailure(__('Use Your connection to manage your own OAuth account.'), reason: 'oauth_personal_connection_required');
            }
            GenericRestTargetConfig::credential($locked)?->delete();
            if ($config->auth_mode === 'client_credentials') {
                DownstreamOAuthGrantScope::forTarget($locked)->credentials(DownstreamOAuthMachineGrant::PURPOSE)->delete();
                DownstreamOAuthProfile::forTarget($locked)?->delete();
            }
            $config->forceFill(['binding_id' => (string) Str::ulid()])->save();
            $this->resetVerification($locked);
            $this->activity->recordRequired(CorrelationId::current(), 'rest-target-disconnect', 'success', $locked);
        });

        return new TargetConnectorResult(statusMessage: __('Stored REST credentials were removed locally. Revoke remote credentials at the provider if needed. No-auth Targets remain usable subject to current access and Pause.'));
    }

    public function test(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        return $this->check($target, true, $authorize);
    }

    public function checkReachability(Target $target, ?Closure $authorize = null): TargetConnectorResult
    {
        return $this->check($target, false, $authorize);
    }

    private function check(Target $target, bool $authenticated, ?Closure $authorize): TargetConnectorResult
    {
        $authorize ??= static fn (): bool => true;
        $kind = $authenticated ? TargetCheckEvidence::REST_AUTH : TargetCheckEvidence::REST_HTTPS;
        [$snapshot, $config, $credential, $attempt] = DB::transaction(function () use ($target, $authenticated, $authorize, $kind): array {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $this->admit($authorize);
            if (TargetOperationGate::isPaused($locked)) {
                throw new TargetConnectorFailure(__('Resume Target operations before testing.'), reason: 'target_paused');
            }
            $config = $this->authority->configuration($locked);
            if ($authenticated && $config->auth_mode === 'user_oauth') {
                throw new TargetConnectorFailure(__('Use Your connection to verify your own OAuth account.'), reason: 'oauth_personal_connection_required');
            }
            if ($authenticated && $config->probe_path === null) {
                throw new TargetConnectorFailure(__('Configure an optional known read-only GET verification path, or use the HTTPS reachability check. API execution does not require verification.'), 'rest_probe_path', 'probe_unconfigured');
            }

            return [$locked, $config, GenericRestTargetConfig::credential($locked), TargetCheckEvidence::beginLocked($locked, $kind)];
        });
        $failure = null;
        $status = null;
        try {
            $route = $this->authority->route($snapshot);
            $guard = $this->authority->guard($snapshot, $config, $route, $authorize, $credential,
                checkCredential: $authenticated, checkProbe: $authenticated);
            if ($authenticated) {
                $oauth = $config->auth_mode === 'client_credentials' ? $this->oauth->prepare($snapshot, $config, null, $authorize) : null;
                $auth = ($oauth->auth ?? $this->vault->open($snapshot, $config, $credential))->apply(ApiWireParameters::fromPairs([]));
                $dispatch = function () use ($guard, $oauth): void {
                    $guard();
                    if ($oauth !== null) {
                        ($oauth->guard)();
                    }
                };
                $response = $this->transport->request($config->base_url, 'GET', (string) $config->probe_path, $auth['query'],
                    trustedHeaders: $auth['headers'], relay: $route, beforeDispatch: $dispatch);
                $status = $response->status;
                if ($status < 200 || $status >= 300) {
                    $failure = 'upstream_http_error';
                    if ($oauth !== null) {
                        // Observe an invalidated grant without replaying the probe.
                        // A subsequent explicit check can acquire a fresh token.
                        try {
                            ($oauth->observe)($response);
                        } catch (\Throwable) {
                            $failure = 'oauth_observation_unavailable';
                        }
                    }
                }
            } else {
                $status = $this->http->requestApi('HEAD', $config->base_url, $this->budgets->apiRequest(), relay: $route, beforeDispatch: $guard)->status;
            }
        } catch (OutboundRequestException $exception) {
            if (! $authenticated && $exception->reason === 'unsafe_redirect' && is_int($exception->details['http_status'] ?? null)) {
                $status = $exception->details['http_status'];
            } else {
                $failure = $exception->reason;
            }
        } catch (RuntimeException) {
            $failure = 'credential_unavailable';
        }
        DB::transaction(function () use ($snapshot, $config, $credential, $attempt, $kind, $authenticated, $authorize, $failure): void {
            $locked = Target::query()->whereKey($snapshot->getKey())->lockForUpdate()->first();
            $current = $locked === null ? null : GenericRestTargetConfig::forTarget($locked);
            if ($locked === null || $current === null || ! $authorize() || TargetOperationGate::isPaused($locked)
                || $current->binding_id !== $config->binding_id || $current->base_url !== $config->base_url
                || ($authenticated && ($current->probe_path !== $config->probe_path
                    || GenericRestTargetConfig::credential($locked)?->dispatchFingerprint() !== $credential?->dispatchFingerprint()))
                || ! TargetCheckEvidence::isCurrentLocked($snapshot, $locked, $kind, $attempt)) {
                throw new TargetConnectorFailure(__('A newer REST configuration or check superseded this result.'), reason: 'target_changed');
            }
            TargetCheckEvidence::recordLocked($locked, $kind, $failure);
            if ($authenticated && $failure === null) {
                $locked->forceFill(['connection_state' => TargetConnectionState::Connected,
                    'connected_at' => now(), 'last_tested_at' => now(), 'last_success_at' => now(), 'last_error_code' => null])->save();
            } elseif ($failure !== null) {
                $locked->forceFill(['last_failure_at' => now(), 'last_failure_code' => $failure])->save();
            }
        });
        if ($failure !== null) {
            throw new TargetConnectorFailure(__('REST connection check failed: :reason.', ['reason' => $failure]), reason: $failure,
                diagnostics: $status === null ? [] : ['http_status' => $status]);
        }

        return new TargetConnectorResult(statusMessage: $authenticated
            ? __('Configured read-only GET verification succeeded (HTTP :status).', ['status' => $status])
            : __('The registered HTTPS API endpoint responded (HTTP :status). No credential was sent; authentication state is unchanged.', ['status' => $status]));
    }

    private function resetVerification(Target $target): void
    {
        TargetCheckEvidence::invalidateLocked($target, TargetCheckEvidence::REST_AUTH);
        $target->forceFill(['connection_state' => TargetConnectionState::Disconnected, 'connected_at' => null,
            'last_tested_at' => null, 'last_error_code' => null])->save();
    }

    private function admit(?Closure $authorize): void
    {
        if ($authorize !== null && ! $authorize()) {
            throw new TargetConnectorFailure(__('This action is unauthorized.'), reason: 'forbidden');
        }
    }

    /** @param array<string,mixed> $input
     * @return array<string,mixed>
     */
    private function settings(array $input, bool $editing = false): array
    {
        try {
            $base = $this->policy->canonicalBaseUrl((string) ($input['rest_base_url'] ?? ''));
        } catch (UnsafeOutboundTarget|OutboundRequestException) {
            throw new TargetConnectorFailure(__('API base must be a valid registered public HTTPS URL.'), 'rest_base_url', 'unsafe_target');
        }
        $mode = (string) ($input['rest_auth_mode'] ?? '');
        if (! in_array($mode, ['none', 'bearer', 'basic', 'api_key', 'user_oauth', 'client_credentials'], true)) {
            throw new TargetConnectorFailure(__('Choose a supported REST authentication mode.'), 'rest_auth_mode', 'invalid_input');
        }
        $options = $mode === 'api_key' ? ['location' => (string) ($input['rest_key_location'] ?? ''),
            'name' => (string) ($input['rest_key_name'] ?? '')] : [];
        $probe = $input['rest_probe_path'] ?? null;
        if ($probe !== null && (! is_string($probe) || ! str_starts_with($probe, '/') || str_starts_with($probe, '//')
            || preg_match('/[\\\\?#\x00-\x20\x7f]/', $probe) === 1)) {
            throw new TargetConnectorFailure(__('Verification path must be relative to the registered API root.'), 'rest_probe_path', 'invalid_input');
        }
        $source = $input['rest_spec_source'] ?? 'none';
        $spec = ['spec_url' => null, 'document_auth' => null];
        $origins = [];
        try {
            if ($source === 'url') {
                $spec['spec_url'] = $this->policy->validate((string) ($input['rest_spec_url'] ?? ''))->url;
                $spec['spec_document'] = null;
                $spec['spec_entrypoint'] = null;
                $spec['spec_bundle'] = null;
                $modeDoc = $input['rest_doc_auth_mode'] ?? 'none';
                if ($modeDoc !== 'none') {
                    $binding = ['mode' => $modeDoc, 'secret' => $input['rest_doc_auth_secret'] ?? null,
                        'username' => $input['rest_doc_auth_username'] ?? null,
                        'location' => $input['rest_doc_key_location'] ?? null, 'name' => $input['rest_doc_key_name'] ?? null];
                    if ($editing && ($binding['secret'] === null || $binding['secret'] === '')) {
                        unset($spec['document_auth']);
                    } else {
                        RestAuthentication::fromBindings([$binding]);
                        $spec['document_auth'] = ['origin' => OpenApiDocumentReferences::origin($spec['spec_url']), 'bindings' => [$binding]];
                    }
                }
            } elseif ($source === 'upload') {
                $file = $input['rest_spec_file'] ?? null;
                if ($file instanceof UploadedFile) {
                    $bundle = $this->documents->read($file, $input['rest_spec_entry'] ?? null);
                    $spec['spec_document'] = $bundle['document'];
                    $spec['spec_entrypoint'] = $bundle['entry'];
                    $spec['spec_bundle'] = $bundle['files'];
                } elseif (! $editing) {
                    throw new InvalidArgumentException('Missing description.');
                }
            } elseif ($source === 'none') {
                $spec['spec_document'] = null;
                $spec['spec_entrypoint'] = null;
                $spec['spec_bundle'] = null;
            } else {
                throw new InvalidArgumentException('Invalid description source.');
            }
            foreach (preg_split('/\R/', trim((string) ($input['rest_reference_origins'] ?? ''))) ?: [] as $origin) {
                if (trim($origin) === '') {
                    continue;
                }
                $normalized = $this->policy->canonicalBaseUrl(trim($origin));
                if (rtrim((string) parse_url($normalized, PHP_URL_PATH), '/') !== '') {
                    throw new InvalidArgumentException('Reference origins must not contain paths.');
                }
                $origins[] = $normalized;
            }
        } catch (UnsafeOutboundTarget|OutboundRequestException|InvalidArgumentException|RuntimeException) {
            throw new TargetConnectorFailure(__('OpenAPI source or reference origin is invalid. Use a JSON/YAML document or registered HTTPS description URL.'), 'rest_spec_source', 'invalid_input');
        }

        return ['base_url' => $base, 'auth_mode' => $mode, 'auth_options' => $options, 'probe_path' => $probe,
            ...$spec, 'reference_origins' => array_values(array_unique($origins))];
    }

    /** @param array<string,mixed> $input
     * @return list<array<string,mixed>>
     */
    private function material(array $input): array
    {
        $mode = (string) ($input['rest_auth_mode'] ?? 'none');
        if ($mode === 'none' || GenericRestOAuth::isOAuth($mode)) {
            return [];
        }
        $bindings = [['mode' => $mode, 'secret' => $input['rest_auth_secret'] ?? null,
            'username' => $input['rest_auth_username'] ?? null, 'location' => $input['rest_key_location'] ?? null,
            'name' => $input['rest_key_name'] ?? null]];
        foreach ((array) ($input['rest_extra_auth'] ?? []) as $extra) {
            if (! is_array($extra)) {
                throw new TargetConnectorFailure(__('Invalid additional authentication binding.'), 'rest_extra_auth', 'invalid_input');
            }
            if (($extra['mode'] ?? null) === null || $extra['mode'] === '') {
                if (! empty($extra['secret']) || ! empty($extra['name']) || ! empty($extra['username'])) {
                    throw new TargetConnectorFailure(__('Select an authentication mode for the additional credential.'), 'rest_extra_auth', 'invalid_input');
                }

                continue;
            }
            $bindings[] = $extra;
        }

        return $bindings;
    }

    /** @param list<array<string,mixed>> $material */
    private function store(Target $target, GenericRestTargetConfig $config, array $material, ?TargetCredential $credential): void
    {
        try {
            $ciphertext = $this->vault->seal($target, $config, $material);
        } catch (OutboundRequestException $exception) {
            throw new TargetConnectorFailure(__($exception->getMessage()), 'rest_auth_secret', $exception->reason);
        } catch (RuntimeException) {
            throw new TargetConnectorFailure(__('Gateway could not securely store REST credentials.'), 'rest_auth_secret', 'credential_storage_failed');
        }
        if ($credential !== null) {
            $credential->supersedeAuthority($ciphertext);
        } else {
            TargetCredential::query()->create(['target_record_id' => $target->getKey(), 'connector_type' => $this->type(),
                'purpose' => GenericRestTargetConfig::PURPOSE, 'encrypted_payload' => $ciphertext]);
        }
    }

    public function publicMetadata(array $targets): array
    {
        $result = [];
        $ids = array_map(static fn (Target $target): string => (string) $target->getKey(), $targets);
        foreach (GenericRestTargetConfig::query()->whereIn('target_record_id', $ids)
            ->select(['target_record_id', 'base_url', 'auth_mode', 'spec_url'])
            ->selectRaw('CASE WHEN spec_document IS NULL THEN 0 ELSE 1 END AS has_uploaded_spec')->get() as $config) {
            $result[$config->target_record_id] = ['rest_api' => ['base_url' => $config->base_url,
                'auth_mode' => $config->auth_mode, 'has_openapi_spec' => $config->spec_url !== null || (bool) $config->getAttribute('has_uploaded_spec')]];
        }

        return $result;
    }

    public function ownsOAuthState(string $stateHash): bool
    {
        return app(PersonalOAuthCallback::class)->ownsOAuthState($this->type(), $stateHash);
    }

    public function completeOAuthCallback(string $state, ?string $code, ?string $issuer, ?string $error): TargetOAuthCallbackResult
    {
        return app(PersonalOAuthCallback::class)->completeOAuthCallback($this->type(),
            fn (Target $target, User $actor) => app(GenericRestOAuth::class)->binding($target, $actor, app(RestOAuthAccess::class)->guard($actor, $target), true),
            $state, $code, $issuer, $error);
    }

    public function oauthCallbackDiagnosticOperation(): string
    {
        return 'rest-oauth-callback';
    }

    public function hasPendingDeletion(Target $target): bool
    {
        if ($target->connector_type !== $this->type()) {
            return false;
        }

        return DB::table(DownstreamOAuthStore::FLOWS)->where('target_record_id', $target->getKey())
            ->where(fn ($query) => $query->whereNotNull('consumed_at')->orWhere('expires_at', '>', now()))->exists()
            || DB::table(DownstreamOAuthStore::REVOCATION_INTENTS)->where('target_record_id', $target->getKey())->exists()
            || DB::table(DownstreamOAuthStore::REFRESH_INTENTS)->where('target_record_id', $target->getKey())->exists();
    }
}
