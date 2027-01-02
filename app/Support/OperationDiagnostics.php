<?php

namespace App\Support;

use App\Domain\Targets\Target;
use App\Infrastructure\Http\PublicIpAddressPolicy;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use JsonException;
use Mcp\Schema\Enum\ProtocolVersion;
use Throwable;

/**
 * Operator-safe diagnostics for every connector and transport.
 *
 * Error codes are stable machine identities; explanations and next steps are
 * UI-only guidance, never replacements for original observed error codes/text.
 * Preserve useful provider/transport detail for permissioned diagnostics;
 * redact secret values instead of blindly hiding paths, messages or URLs.
 */
final class OperationDiagnostics
{
    /** Known method labels for bounded observations, not a dispatch allowlist. */
    public const MCP_METHODS = ['initialize', 'server/discover', 'tools/list', 'tools/call', 'ping',
        'resources/list', 'resources/read', 'prompts/list', 'prompts/get', 'server/listen'];

    /**
     * Best-effort report. Reporting must not change a remote operation outcome.
     *
     * @param  array<string,mixed>  $details
     */
    public static function failure(
        string $operation, string $code, ?Target $target = null, array $details = [],
        ?string $correlationId = null,
    ): string {
        $reference = is_string($correlationId) && Str::isUuid($correlationId)
            ? $correlationId : CorrelationId::current();
        try {
            // An error during redaction must not fall back to logging raw
            // upstream evidence, nor change an already completed remote effect.
            $safe = [
                'correlation_id' => $reference,
                'operation' => self::identifier($operation, 128),
                'error_code' => self::identifier($code, 64),
                'target_id' => $target?->target_id,
                'connector_type' => $target?->connector_type,
                ...self::safeContext($details),
            ];
            // Exact protective classification belongs in host-operator
            // diagnostics, not in a catalog or an actor-scoped Activity row.
            if (($safe['representation_failure']['reason'] ?? null) === 'document_protective_inspection_withheld') {
                $safe['representation_failure'] = self::representationFailureContext($details['representation_failure'], operatorLog: true);
            }
            Log::warning('Gateway operation failure.', $safe);
        } catch (Throwable) {
            // Logging failures must not change OAuth/SSH side effects or responses.
        }

        return $reference;
    }

    /**
     * Unknown exceptions may include arbitrary inputs/SQL bindings in their
     * messages. Preserve native type and numeric/SQLSTATE codes, explicitly
     * marking the omitted text. Known domain/provider errors use their own
     * observed, selectively redacted evidence instead.
     *
     * @return array<string,mixed>
     */
    public static function unexpectedExceptionContext(Throwable $exception): array
    {
        $details = ['exception_class' => $exception::class, 'exception_message_omitted' => true];
        $cause = $exception->getPrevious();
        if ($cause !== null) {
            $details['cause_exception_class'] = $cause::class;
        }
        foreach (['exception_location' => $exception, 'cause_exception_location' => $cause] as $key => $error) {
            if ($error !== null && str_starts_with($error->getFile(), base_path().DIRECTORY_SEPARATOR)) {
                $details[$key] = substr($error->getFile(), strlen(base_path()) + 1).':'.$error->getLine();
            }
        }
        // Exception subclasses can assign the native protected code property;
        // do not assume that every unexpected exception follows its PHPDoc.
        /** @var mixed $code */
        $code = $exception->getCode();
        if (is_int($code) || (is_string($code) && preg_match('/^[A-Z0-9]{5}$/D', $code) === 1)) {
            $details['source_error_code'] = $code;
        }
        if ($cause instanceof \PDOException && is_int($cause->errorInfo[1] ?? null)) {
            $details['driver_error_code'] = $cause->errorInfo[1];
        }

        return $details;
    }

    /**
     * Native decoder evidence, without copying the input or response bytes.
     *
     * @return array<string,mixed>
     */
    public static function jsonDecodeContext(JsonException $exception, int $depth): array
    {
        return [
            'source_error_code' => $exception->getCode(),
            'source_error_message' => $exception->getMessage(),
            ...($exception->getCode() === JSON_ERROR_DEPTH ? ['json_decode_max_depth' => $depth] : []),
        ];
    }

    /**
     * Only an observed rate-window countdown is suitable for a public retry hint.
     * A different rate_limited source (for example active Job capacity) may
     * have no determinable retry time. Never invent one or imply replay safety.
     *
     * @param  array<string,mixed>  $details
     * @return array{retry_after_seconds?:int}
     */
    public static function rateLimitRetry(string $code, array $details): array
    {
        $seconds = $details['retry_after_seconds'] ?? null;

        return $code === 'rate_limited' && is_int($seconds) && $seconds >= 0
            ? ['retry_after_seconds' => $seconds] : [];
    }

    /**
     * Canonical redacted diagnostic context shared by Activity, MCP, Admin and logs.
     * Keep source messages/codes as received, marking configured truncation.
     * The same selective redaction applies on both storage and retrieval.
     *
     * @param  array<string,mixed>  $details
     * @return array<string,mixed>
     */
    public static function safeContext(array $details): array
    {
        $safe = [];
        if (($details['operation_kind'] ?? null) === 'ssh_verify') {
            $safe['operation_kind'] = 'ssh_verify';
        }
        $origin = $details['failure_origin'] ?? null;
        if (is_string($origin) && in_array($origin, [
            'gateway_admission', 'gateway_transport', 'gateway_response', 'gateway_runtime',
            'downstream_http', 'downstream_mcp', 'unknown',
        ], true)) {
            $safe['failure_origin'] = $origin;
        }
        $stage = $details['failure_stage'] ?? null;
        if (is_string($stage) && in_array($stage, [
            'dns_lookup', 'dns_timeout', 'deadline_before_dispatch',
            'tcp_connect', 'tls_handshake', 'request_timeout',
            'connection_setup', 'relay_socks_connect', 'response_transfer', 'response_body',
            'remote_http', 'operation', 'admission', 'unknown',
            'batch_dispatch', 'batch_finalize', 'batch_reconciliation',
            'prepublication', 'discovery', 'initialize', 'initialized_notification',
            'private_mcp_binding', 'private_mcp_ssh', 'stdio_transport', 'stdio_response', 'stdio_discovery', 'stdio_initialize', 'ssh_forward',
        ], true)) {
            $safe['failure_stage'] = $stage;
        }
        $downstreamMethod = $details['downstream_mcp_method'] ?? null;
        if (is_string($downstreamMethod) && in_array($downstreamMethod, [...self::MCP_METHODS, 'notifications/initialized'], true)) {
            $safe['downstream_mcp_method'] = $downstreamMethod;
        }
        // Trusted OAuth authenticators record exact rejected phases/reasons
        // without copying request bodies, JWT claims, secrets or provider text.
        // Keep the evidence available through the existing Activity/Admin/AI
        // diagnostic path; invalid_client remains the public OAuth response.
        $oauthStages = [
            'client_identity', 'client_profile', 'client_auth_method', 'client_assertion',
            'dcr_client_auth', 'jwt_header', 'jwks_resolution', 'jwt_signature',
            'jwt_time', 'jwt_claims', 'jwt_audience', 'jwt_replay', 'request_execution',
            'resource_token', 'resource_binding',
        ];
        $oauthReasons = [
            'client_id_missing_or_invalid', 'client_profile_unavailable', 'profile_lookup_failed',
            'authentication_strategy_unsupported', 'secret_method_or_format_invalid',
            'secret_mismatch_or_client_unavailable', 'conflicting_authentication_methods',
            'assertion_missing_or_invalid_type', 'malformed_assertion_header',
            'unsupported_assertion_header', 'assertion_key_id_unavailable',
            'assertion_signature_invalid', 'assertion_time_invalid', 'assertion_verification_failed',
            'verified_header_mismatch', 'assertion_claims_invalid', 'assertion_lifetime_invalid',
            'assertion_audience_invalid', 'assertion_replayed', 'metadata_temporarily_unavailable',
            'unexpected_authentication_failure', 'unhandled_exception',
            'bearer_invalid', 'bearer_verification_failed', 'bearer_time_invalid', 'bearer_signature_invalid', 'token_rejected_unclassified',
            'token_record_unavailable', 'token_revoked', 'consent_revoked',
            'user_access_disabled', 'user_ai_access_disabled', 'token_user_mismatch',
            'token_client_mismatch', 'token_profile_unavailable', 'token_profile_mismatch',
            'token_resource_mismatch', 'consent_resource_mismatch', 'token_expired',
            'token_or_consent_scope_mismatch', 'token_user_invalid', 'token_user_unavailable', 'token_id_missing',
        ];
        $oauthStage = $details['oauth_failure_stage'] ?? null;
        if (is_string($oauthStage) && in_array($oauthStage, $oauthStages, true)) {
            $safe['oauth_failure_stage'] = $oauthStage;
        }
        $oauthReason = $details['oauth_failure_reason'] ?? null;
        if (is_string($oauthReason) && in_array($oauthReason, $oauthReasons, true)) {
            $safe['oauth_failure_reason'] = $oauthReason;
        }
        // Shared SSRF rejection context. Only policy-defined reason names and
        // literal numeric IPs enter the operator log or browser diagnostics.
        $rejection = $details['outbound_rejection_reason'] ?? null;
        if (is_string($rejection) && in_array($rejection, [
            'invalid_target', 'invalid_url', 'https_required', 'unsupported_url_components',
            'invalid_host', 'invalid_path', 'origin_not_allowed', 'origin_mismatch',
            'dns_no_address', 'dns_non_public', 'dns_too_many_addresses', 'dns_invalid_address',
        ], true)) {
            $safe['outbound_rejection_reason'] = $rejection;
            if ($rejection === 'dns_non_public') {
                $address = $details['outbound_rejected_address'] ?? null;
                if (is_string($address) && strlen($address) <= 45
                    && filter_var($address, FILTER_VALIDATE_IP) !== false
                    && ! (new PublicIpAddressPolicy)->isPublic($address)) {
                    $safe['outbound_rejected_address'] = $address;
                }
                $addressSource = $details['outbound_address_source'] ?? null;
                if (isset($safe['outbound_rejected_address']) && is_string($addressSource)
                    && in_array($addressSource, ['literal', 'dns'], true)) {
                    $safe['outbound_address_source'] = $addressSource;
                }
                $addressClass = $details['outbound_address_class'] ?? null;
                if (is_string($addressClass) && in_array($addressClass, [
                    'loopback', 'private', 'link_local', 'restricted',
                ], true)) {
                    $safe['outbound_address_class'] = $addressClass;
                }
            }
        }
        $status = $details['http_status'] ?? $details['remote_http_status'] ?? null;
        if (is_int($status) && $status >= 100 && $status <= 599) {
            $safe['remote_http_status'] = $status;
        }
        $upstreamRequestId = $details['upstream_request_id'] ?? null;
        if (is_string($upstreamRequestId) && $upstreamRequestId !== '' && strlen($upstreamRequestId) <= 128
            && preg_match('/[\x00-\x1f\x7f]/', $upstreamRequestId) !== 1) {
            $safe['upstream_request_id'] = DiagnosticRedactor::text($upstreamRequestId);
        }
        $timeout = $details['openapi_timeout_seconds'] ?? null;
        if (is_int($timeout) && $timeout > 0) {
            $safe['openapi_timeout_seconds'] = $timeout;
        }
        $notSent = $details['pre_dispatch'] ?? $details['request_not_sent'] ?? null;
        if (is_bool($notSent)) {
            $safe['request_not_sent'] = $notSent;
        }
        $safe += self::rateLimitRetry('rate_limited', $details);
        if (is_bool($details['retry_safe'] ?? null)) {
            $safe['retry_safe'] = $details['retry_safe'];
        }
        if (is_bool($details['effect_unconfirmed'] ?? null)) {
            $safe['effect_unconfirmed'] = $details['effect_unconfirmed'];
        }
        // SFTP failures distinguish a confirmed destination preflight
        // rejection from an ambiguous publish. Stage residue is tracked
        // separately; only safe booleans enter Activity diagnostics.
        foreach (['publication_attempted', 'temporary_cleanup_confirmed', 'batch_effect_admitted', 'job_launch_admitted', 'script_launch_attempted', 'script_staging_verified'] as $field) {
            if (is_bool($details[$field] ?? null)) {
                $safe[$field] = $details[$field];
            }
        }
        // Compound script evidence is server-generated, scoped and bounded.
        // Retain the original generated locator only when cleanup is uncertain.
        $scriptStage = $details['script_stage'] ?? null;
        if (is_string($scriptStage) && in_array($scriptStage, ['prepare', 'upload', 'launch'], true)) {
            $safe['script_stage'] = $scriptStage;
            $scriptPath = $details['script_staging_path'] ?? null;
            if (($details['temporary_cleanup_confirmed'] ?? null) === false
                && is_string($scriptPath)
                && preg_match('~\A/var/tmp/\.mcp-gateway-script-[a-f0-9]{32}\z~D', $scriptPath) === 1) {
                $safe['script_staging_path'] = $scriptPath;
            }
            $cleanupCode = $details['script_cleanup_error_code'] ?? null;
            if (is_string($cleanupCode) && preg_match('/\A[a-z][a-z0-9_]{0,63}\z/D', $cleanupCode) === 1) {
                $safe['script_cleanup_error_code'] = $cleanupCode;
            }
            if (($details['temporary_cleanup_confirmed'] ?? null) === false
                && is_array($details['script_cleanup_diagnostics'] ?? null)) {
                // Scope the nested context to the cleanup attempt. Reuse
                // canonical filtering without accepting nested compounds or
                // interpreting cleanup certainty as launch certainty.
                $cleanup = self::safeContext(array_diff_key($details['script_cleanup_diagnostics'], [
                    'script_stage' => true, 'script_cleanup_diagnostics' => true, 'provider_observation' => true,
                    'script_staging_path' => true, 'temporary_cleanup_confirmed' => true,
                ]));
                if ($cleanup !== []) {
                    $safe['script_cleanup_diagnostics'] = $cleanup;
                }
            }
        }
        if (($details['script_control_stderr_truncated'] ?? null) === true) {
            $safe['script_control_stderr_truncated'] = true;
        }
        $controlFailure = $details['script_control_failure'] ?? null;
        if (is_string($controlFailure) && in_array($controlFailure, [
            'umask_failed', 'interpreter_unavailable', 'hash_unavailable',
            'directory_create_failed', 'directory_identity_unverified',
            'witness_write_failed', 'witness_identity_unverified',
            'cleanup_identity_unverified', 'payload_remove_failed', 'directory_remove_failed',
        ], true)) {
            $safe['script_control_failure'] = $controlFailure;
        }
        if (($details['provider_cause_unknown'] ?? null) === true
            || ($details['provider_cause'] ?? null) === 'unknown') {
            $safe['provider_cause'] = 'unknown';
        }
        $phase = $details['phase'] ?? $details['response_phase'] ?? null;
        if (is_string($phase) && in_array($phase, [
            'content_length', 'collected_body', 'decoded_body', 'wire_progress',
        ], true)) {
            $safe['response_phase'] = $phase;
        }
        foreach (['limit_bytes', 'observed_bytes', 'json_decode_max_depth'] as $key) {
            $value = $details[$key] ?? null;
            if (is_int($value) && $value >= 0) {
                $safe[$key] = $value;
            }
        }

        // Trusted deferred Batch identity and provider cause-chain. Preserve
        // bounded references, but never inputs, secrets or command output.
        foreach (['batch_id', 'batch_child_id', 'job_id'] as $key) {
            $value = $details[$key] ?? null;
            if (is_string($value) && Str::isUlid($value)) {
                $safe[$key] = $value;
            }
        }
        $jobStage = $details['job_stage'] ?? null;
        if (is_string($jobStage) && in_array($jobStage, ['probe', 'staging_directory', 'staging_files', 'dispatch_admission', 'launch'], true)) {
            $safe['job_stage'] = $jobStage;
        }
        foreach (['attempt_id', 'downstream_diagnostic_reference'] as $key) {
            $value = $details[$key] ?? null;
            if (is_string($value) && Str::isUuid($value)) {
                $safe[$key] = $value;
            }
        }
        foreach (['batch_status', 'authoritative_status', 'late_provider_status'] as $key) {
            $value = $details[$key] ?? null;
            if (is_string($value) && in_array($value, [
                'queued', 'running', 'dispatching', 'cancel_requested',
                'canceled', 'completed', 'failed', 'blocked', 'partial', 'outcome_unknown',
                'preparing', 'launch_unknown', 'unsupported', 'retired',
            ], true)) {
                $safe[$key] = $value;
            }
        }
        if (in_array($details['source_channel'] ?? null, ['web', 'mcp'], true)) {
            $safe['source_channel'] = $details['source_channel'];
        }
        if (is_bool($details['late_response_after_lease'] ?? null)) {
            $safe['late_response_after_lease'] = $details['late_response_after_lease'];
        }
        $providerCode = $details['provider_error_code'] ?? null;
        if (is_string($providerCode) && preg_match('/^[a-z][a-z0-9_.-]{0,63}$/D', $providerCode) === 1) {
            $safe['provider_error_code'] = $providerCode;
        }
        $authoritativeCode = $details['authoritative_error_code'] ?? null;
        if (is_string($authoritativeCode) && preg_match('/^[a-z][a-z0-9_.-]{0,63}$/D', $authoritativeCode) === 1) {
            $safe['authoritative_error_code'] = $authoritativeCode;
        }
        $exitCode = $details['remote_exit_code'] ?? null;
        if (is_int($exitCode) && $exitCode >= -1 && $exitCode <= 255) {
            $safe['remote_exit_code'] = $exitCode;
        }

        // Native client exit status is not a confirmed remote command exit.
        $nativeExit = $details['native_ssh_exit_code'] ?? null;
        if (is_int($nativeExit) && $nativeExit >= 0 && $nativeExit <= 255) {
            $safe['native_ssh_exit_code'] = $nativeExit;
        }
        $stderrBytes = $details['native_ssh_stderr_bytes'] ?? null;
        if (is_int($stderrBytes) && $stderrBytes >= 0) {
            $safe['native_ssh_stderr_bytes'] = $stderrBytes;
        }

        $nativeLogBytes = $details['native_ssh_client_log_bytes'] ?? null;
        if (is_int($nativeLogBytes) && $nativeLogBytes >= 0) {
            $safe['native_ssh_client_log_bytes'] = $nativeLogBytes;
        }
        if (is_bool($details['native_ssh_channel_observed'] ?? null)) {
            $safe['native_ssh_channel_observed'] = $details['native_ssh_channel_observed'];
        }

        // Explicit request identity for registered REST API operations.
        // Preserve only one bounded relative path and method, never a query,
        // request body, credential, Authorization header or full URL. The
        // owning connector replaces its exact stored key before calling us.
        // Retention and actor/Target scoping remain in the existing Activity
        // and operation-diagnostics-read paths.
        $api = $details['api_operation'] ?? null;
        if (is_array($api)) {
            $identity = [];
            $method = $api['method'] ?? null;
            if (is_string($method) && preg_match('/^[A-Z][A-Z0-9-]{0,31}$/D', $method) === 1) {
                $identity['method'] = $method;
            }
            $path = $api['relative_path'] ?? null;
            if (is_string($path) && strlen($path) <= 1024 && str_starts_with($path, '/')
                && ! str_starts_with($path, '//')
                && preg_match('/[?#\x00-\x20\x7f]/', $path) !== 1) {
                $identity['relative_path'] = DiagnosticRedactor::text($path);
            }
            $fingerprint = $api['path_sha256'] ?? null;
            if (is_string($fingerprint) && preg_match('/^[a-f0-9]{64}$/D', $fingerprint) === 1) {
                $identity['path_sha256'] = $fingerprint;
            }
            $requestId = $api['provider_request_id'] ?? null;
            if (is_string($requestId) && strlen($requestId) <= 256) {
                $identity['provider_request_id'] = DiagnosticRedactor::text(
                    preg_replace('/[\x00-\x1f\x7f]/', '', $requestId) ?? '',
                );
            }
            if ($identity !== []) {
                $safe['api_operation'] = $identity;
            }
        }

        // MCP boundary observations are server-derived metadata. No caller
        // IDs, headers, arguments, schemas, session IDs or result bodies.
        $boundary = $details['mcp_boundary'] ?? null;
        if (is_array($boundary)) {
            $fields = [];
            foreach ([
                'method' => [...self::MCP_METHODS, 'session_delete', 'other', 'unknown'],
                'requested_method' => [...self::MCP_METHODS, 'other'],
                'reason' => ['resource_host_misconfigured', 'tool_not_registered', 'tool_arguments_invalid'],
                'result_kind' => ['inventory', 'initialized', 'discovered', 'jsonrpc_error', 'tool_error', 'http_rejected', 'http_only', 'server_exception'],
                'observation' => ['sdk_response', 'wire_envelope', 'http_only', 'server_exception'],
            ] as $key => $values) {
                if (in_array($boundary[$key] ?? null, $values, true)) {
                    $fields[$key] = $boundary[$key];
                }
            }
            $version = $boundary['protocol_version'] ?? null;
            if (is_string($version) && ProtocolVersion::tryFrom($version) !== null) {
                $fields['protocol_version'] = $version;
            }
            foreach (['duration_ms', 'sdk_response_count', 'observed_failure_count', 'tool_count'] as $key) {
                if (is_int($boundary[$key] ?? null) && $boundary[$key] >= 0) {
                    $fields[$key] = $boundary[$key];
                }
            }
            if (is_int($boundary['http_status'] ?? null) && $boundary['http_status'] >= 100 && $boundary['http_status'] <= 599) {
                $fields['http_status'] = $boundary['http_status'];
            }
            if (is_int($boundary['jsonrpc_code'] ?? null)) {
                $fields['jsonrpc_code'] = $boundary['jsonrpc_code'];
            }
            if (is_string($boundary['inventory_sha256'] ?? null) && preg_match('/^[a-f0-9]{64}$/D', $boundary['inventory_sha256']) === 1) {
                $fields['inventory_sha256'] = $boundary['inventory_sha256'];
            }
            foreach (['has_more', 'message_omitted'] as $key) {
                if (is_bool($boundary[$key] ?? null)) {
                    $fields[$key] = $boundary[$key];
                }
            }
            if ($fields !== []) {
                $safe['mcp_boundary'] = $fields;
            }
        }

        // Timings are server-derived, numeric and bounded. Never accept
        // arbitrary stage labels, URLs or payload-shaped diagnostic fields.
        $timing = $details['timing'] ?? null;
        if (is_array($timing)) {
            $allowed = ['total_ms', ...OperationTiming::STAGES, 'outbound_calls', 'curl_observed_calls'];
            $safeTiming = [];
            foreach ($allowed as $name) {
                $value = $timing[$name] ?? null;
                $limit = str_ends_with($name, '_calls') ? 128 : OperationTiming::MAX_MS;
                if (is_int($value) && $value >= 0 && $value <= $limit) {
                    $safeTiming[$name] = $value;
                }
            }
            if ($safeTiming !== []) {
                $safe['timing'] = $safeTiming;
            }
        }

        // Preserve observed native codes and messages *alongside* classifications,
        // rather than forcing unknown provider errors into Gateway's code vocabulary.
        foreach (['source_error_code', 'source_error_message', 'source_error_structured_message', 'gateway_error_message'] as $key) {
            $value = $details[$key] ?? null;
            if (! is_string($value) && ! is_int($value)) {
                continue;
            }

            if (is_int($value)) {
                $safe[$key] = $value;

                continue;
            }

            $redacted = DiagnosticRedactor::text($value);
            $limit = (int) config('activity.'.($key === 'source_error_code'
                ? 'diagnostic_code_max_bytes' : 'diagnostic_message_max_bytes'), 65536);
            $limit = max(128, $limit);
            $safe[$key] = strlen($redacted) > $limit
                ? mb_strcut($redacted, 0, $limit, 'UTF-8') : $redacted;
            if (strlen($redacted) > $limit || ($details[$key.'_truncated'] ?? false) === true) {
                $safe[$key.'_truncated'] = true;
            }
        }

        foreach (['exception_class', 'cause_exception_class'] as $field) {
            $exceptionClass = $details[$field] ?? null;
            if (is_string($exceptionClass) && strlen($exceptionClass) <= 256
                && ctype_alnum(str_replace(['\\', '_'], '', $exceptionClass))) {
                $safe[$field] = $exceptionClass;
            }
        }
        foreach (['exception_location', 'cause_exception_location'] as $field) {
            $value = $details[$field] ?? null;
            if (is_string($value) && strlen($value) <= 512
                && preg_match('~^(?:app|vendor|bootstrap|routes|tests)/[A-Za-z0-9_./-]+\.php:[0-9]+$~D', $value) === 1) {
                $safe[$field] = $value;
            }
        }
        foreach (['settlement_reference_attached', 'settlement_unconfirmed', 'activity_persisted'] as $field) {
            if (is_bool($details[$field] ?? null)) {
                $safe[$field] = $details[$field];
            }
        }
        if (is_array($details['provider_observation'] ?? null)) {
            // A nested provider observation is evidence, not journal state.
            // Remove recursive containers; apply the same bounded filtering.
            $provider = self::safeContext(array_diff_key($details['provider_observation'], [
                'provider_observation' => true, 'script_cleanup_diagnostics' => true,
            ]));
            if ($provider !== []) {
                $safe['provider_observation'] = $provider;
            }
        }
        if (is_bool($details['exception_message_omitted'] ?? null)) {
            $safe['exception_message_omitted'] = $details['exception_message_omitted'];
        }
        if (is_int($details['driver_error_code'] ?? null)) {
            $safe['driver_error_code'] = $details['driver_error_code'];
        }

        // A failed secondary representation (for example decoding an HTTP
        // rejection) is evidence, not a replacement for the primary outcome.
        if (is_array($details['representation_failure'] ?? null)) {
            $representation = self::representationFailureContext($details['representation_failure']);
            if ($representation !== []) {
                $safe['representation_failure'] = $representation;
            }
        }

        // Prepared argument loss contains only server-generated flags,
        // never caller argument values, member names or a dispatch claim.
        $input = $details['input_projection'] ?? null;
        if (is_array($input) && ($input['complete'] ?? null) === false && ($input['mode'] ?? null) === 'native_fallback') {
            $loss = [];
            foreach (['json_inspection_incomplete', 'duplicate_members_omitted', 'numeric_fidelity_loss_detected'] as $field) {
                if (($input[$field] ?? null) === true) {
                    $loss[$field] = true;
                }
            }
            if ($loss !== []) {
                $safe['input_projection'] = ['complete' => false, 'mode' => 'native_fallback', ...$loss];
            }
        }

        // Projection flags describe the observed error JSON, not its
        // protocol control semantics. Retain them through Activity reads.
        if (is_array($details['rpc_error_json_projection'] ?? null)) {
            $projection = [];
            foreach (['numeric_values_as_strings', 'duplicate_members_omitted', 'json_inspection_incomplete'] as $field) {
                if (($details['rpc_error_json_projection'][$field] ?? null) === true) {
                    $projection[$field] = true;
                }
            }
            if ($projection !== []) {
                $safe['rpc_error_json_projection'] = $projection;
            }
        }

        $unavailable = 0;
        if (array_key_exists('source_error_details', $details)) {
            $redacted = DiagnosticRedactor::value($details['source_error_details']);
            $json = json_encode($redacted, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            if ($json === false && json_last_error() === JSON_ERROR_INF_OR_NAN) {
                // Without the original numeric token, keep the safe siblings
                // and identify null placeholders instead of losing the detail.
                $redacted = JsonFidelity::replaceNonFinite($redacted, $unavailable);
                $json = json_encode($redacted, JSON_INVALID_UTF8_SUBSTITUTE | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            }
            if (is_string($json)) {
                $limit = max(1024, (int) config('activity.diagnostic_details_max_bytes', 131072));
                if (strlen($json) > $limit) {
                    $safe['source_error_details_excerpt'] = mb_strcut($json, 0, $limit, 'UTF-8');
                    $safe['source_error_details_truncated'] = true;
                } else {
                    $safe['source_error_details'] = $redacted;
                }
            }
        } elseif (is_string($details['source_error_details_excerpt'] ?? null)) {
            $limit = max(1024, (int) config('activity.diagnostic_details_max_bytes', 131072));
            $value = DiagnosticRedactor::text($details['source_error_details_excerpt']);
            $safe['source_error_details_excerpt'] = mb_strcut($value, 0, $limit, 'UTF-8');
            $safe['source_error_details_truncated'] = true;
        }
        // Reapplying the existing diagnostic redaction to retained evidence
        // must not discard a previously reported representation loss.
        if (array_key_exists('source_error_details', $safe) || isset($safe['source_error_details_excerpt'])) {
            $previous = $details['source_error_details_unavailable_number_values'] ?? null;
            $unavailable = max($unavailable, is_int($previous) ? $previous : 0);
            if ($unavailable > 0) {
                $safe['source_error_details_unavailable_number_values'] = $unavailable;
            }
        }

        return $safe;
    }

    /** @param array<string, mixed> $details */
    public static function summary(string $code, array $details = [], ?string $operation = null): string
    {
        return match ($code) {
            'oauth_link_required', 'oauth_reconnect_required' => __('The current user needs to link or reconnect their provider account.'),
            'oauth_scope_required' => __('The provider requires additional authorization scopes for this operation.'),
            'oauth_refresh_pending', 'oauth_registration_unconfirmed', 'oauth_callback_pending' => __('A previous OAuth operation has an unconfirmed outcome. Gateway will not automatically replay it.'),
            'oauth_provider_required', 'oauth_profile_changed' => __('The registered Target needs a current reviewed provider configuration.'),
            'oauth_token_acquisition_pending' => __('The service token acquisition budget elapsed before the API request was sent.'),
            'invalid_client' => __('OAuth client authentication failed. Inspect the recorded authentication stage and reason.'),
            'oauth_client_metadata_unavailable' => __('The OAuth client metadata or signing keys could not be obtained reliably.'),
            'request_failed' => self::hasOAuthClientFailureContext($details, $operation)
                ? __('OAuth client authentication failed. Inspect the recorded authentication stage and reason.')
                : __('The operation did not complete safely. Consult the error code and server diagnostic log.'),
            'network_failure' => self::networkSummary($details),
            'tls_failure' => __('The remote TLS certificate, hostname or secure handshake could not be verified.'),
            'unsafe_target' => self::outboundSummary($details),
            'missing_bridge' => __('The WordPress Bridge discovery endpoint was not found.'),
            'incompatible_metadata' => isset(self::safeContext($details)['outbound_rejection_reason'])
                ? __('The WordPress OAuth/MCP metadata violates the Target outbound policy: :reason', ['reason' => self::outboundSummary($details)])
                : __('The WordPress OAuth or MCP metadata is incompatible or returned an unexpected response.'),
            'revocation_pending', 'disconnect_pending' => __('WordPress credential revocation has not been confirmed. The existing credential remains blocked, not forgotten.'),
            'revocation_failed' => __('WordPress did not confirm the OAuth credential revocation.'),
            'revocation_conflict' => __('The credential or revocation state changed while the operation was running.'),
            'revocation_uncertain' => __('A previous WordPress token revoke may have reached the server; no safe replay or cancellation proof exists.'),
            'cancel_not_safe', 'cancel_verification_failed', 'cancel_verification_unavailable' => __('The old WordPress authorization has not been independently verified and the pending disconnect remains in force.'),
            'operation_unconfirmed' => (self::safeContext($details)['operation_kind'] ?? null) === 'ssh_verify'
                ? __('SSH host-key/login verification could not be confirmed. Gateway verification evidence may be incomplete; this check did not request a remote command or credential revocation.')
                : __('Gateway could not confirm durable completion. The remote operation may already have executed.'),
            'refresh_unavailable' => __('WordPress credential renewal is temporarily unavailable. Remote authorization has not necessarily been lost.'),
            'refresh_ambiguous', 'refresh_pending' => __('WordPress token renewal is unconfirmed. Only a matching recovery operation may settle it.'),
            'credential_unavailable' => __('The stored credential could not be opened with the current Gateway encryption configuration.'),
            'missing_credential', 'reconnect_required' => __('This Target has no currently usable authorization.'),
            'authentication_failed', 'credential_invalid' => __('SSH login authentication failed or the stored login credential is invalid.'),
            'host_key_mismatch', 'tcp_peer_mismatch' => __('The SSH server identity did not match the trusted endpoint.'),
            'tcp_unreachable' => __('The SSH endpoint could not be reached under the approved network policy.'),
            'egress_denied' => isset($details['outbound_rejection_reason'])
                ? self::outboundSummary($details)
                : __('The SSH endpoint could not be reached under the approved network policy.'),
            'connection_busy', 'rate_limited', 'admission_unavailable' => __('The connector is temporarily busy or its safety limits are active.'),
            'timeout_unsupported' => __('The PHP worker deadline is shorter than the selected SSH command timeout. No command was dispatched.'),
            'ssh_output_collector_unavailable' => __('The installed SSH library is incompatible with safe bounded command output capture. No command was dispatched.'),
            'connection_unavailable', 'ssh_handshake_failed' => __('The SSH connection could not be established securely.'),
            'outcome_unknown' => __('A remote command or file write may have occurred; do not retry automatically.'),
            'request_query_too_large' => __('The encoded query exceeds the configured API request budget.'),
            'document_graph_budget_exhausted' => __('The remaining OpenAPI document budget cannot accommodate a referenced description.'),
            'response_too_large', 'file_too_large' => __('The data exceeds the configured safe resource limit.'),
            'script_cleanup_unconfirmed' => __('The staged script returned a known result, but its temporary staging cleanup was not confirmed.'),
            'script_preparation_failed' => __('The private staged-script directory or interpreter prerequisites could not be confirmed. The user script was not launched.'),
            'script_staging_failed', 'script_staging_identity_unverified' => __('The exact staged script or its private directory could not be verified. The user script was not launched.'),
            'transfer_timed_out' => __('The file transfer exceeded its allowed execution time.'),
            'duplicate_target_id' => __('A Target with the requested stable ID already exists.'),
            'invalid_ssh_host', 'invalid_ssh_port', 'invalid_ssh_username', 'invalid_ssh_host_key' => __('The supplied SSH registration identity or trust input was rejected locally.'),
            'registration_credential_invalid' => __('The SSH login secret did not satisfy the local credential requirements.'),
            'registration_storage_failed' => __('Gateway could not complete the local Target database or encrypted credential transaction. No remote SSH connection was attempted.'),
            'reverse_route_not_approved' => __('No exact, operator-approved Reverse SSH loopback route exists for this Target, port and tunnel identity.'),
            'reverse_listener_conflict' => __('The approved reverse listener is already owned by another registered SSH Target.'),
            'reverse_listener_unavailable' => __('The approved NL loopback listener was not reachable; no direct fallback or SSH authentication was attempted.'),
            'relay_unavailable' => __('The selected Connection Relay could not establish the approved SOCKS5 route. The Gateway did not fall back to Direct.'),
            'relay_disabled' => __('The selected Connection Relay is disabled. Stored Target authorization is not revoked.'),
            'relay_reverse_conflict' => __('Shared Connection Relay and Reverse SSH cannot be selected for the same SSH Target.'),
            'invalid_input' => __('Some input fields or tool arguments are invalid.'),
            'forbidden', 'target_not_found' => __('This operation or Target is not available to the current user.'),
            'target_paused' => __('Gateway operations on this Target are temporarily paused by the Owner.'),
            'server_error', 'file_unavailable' => __('An internal or downstream operation failed. Consult the server diagnostic log.'),
            default => __('The operation did not complete safely. Consult the error code and server diagnostic log.'),
        };
    }

    /**
     * Return the nonsecret capacity evidence for the caller's own operation,
     * without exposing unrelated retained provider diagnostics.
     *
     * @param  array<string,mixed>  $details
     * @return array<string,mixed>
     */
    public static function resourceLimitContext(array $details): array
    {
        if (! is_int($details['limit_bytes'] ?? null)) {
            return [];
        }

        return array_intersect_key(self::safeContext($details), array_flip([
            'limit_bytes', 'observed_bytes', 'response_phase', 'failure_origin', 'failure_stage',
            'request_not_sent', 'retry_safe', 'effect_unconfirmed',
        ]));
    }

    /**
     * Keep the existing bounded decoder provenance, scoped independently of
     * HTTP status, RPC outcome or requested API dispatch. No body or control
     * values from a rejected representation enter this evidence.
     *
     * @param  array<string,mixed>  $details
     * @return array<string,mixed>
     */
    public static function representationFailureContext(array $details, bool $operatorLog = false): array
    {
        $reason = $details['reason'] ?? null;
        if (in_array($reason, ['document_credential_overlap', 'document_protective_inspection_incomplete',
            'document_protective_inspection_withheld'], true)) {
            // Inspection permission is not permission to confirm credential
            // material. Keep both existing withholding outcomes equivalent
            // to ordinary callers; only the protected host log distinguishes
            // the observed cause. No matcher detail or inspected bytes.
            return ['reason' => $operatorLog ? $reason : 'document_protective_inspection_withheld',
                ...self::safeContext(array_intersect_key($details, array_flip([
                    'failure_origin', 'failure_stage', 'request_not_sent',
                ])))];
        }
        if (! in_array($reason, ['invalid_document_json', 'document_serialization_failed', 'invalid_response_json',
            'unsupported_response_profile', 'invalid_rpc_envelope', 'invalid_rpc_result',
            'incomplete_sse_response'], true)) {
            return [];
        }

        return ['reason' => $reason, ...self::safeContext(array_intersect_key($details, array_flip([
            'failure_origin', 'failure_stage', 'source_error_code', 'source_error_message',
            ...($reason === 'document_serialization_failed' ? [] : ['json_decode_max_depth']),
            'request_not_sent',
        ])))];
    }

    /**
     * The nested HTTP connector error envelope exposes only established safe
     * resource or representation evidence, not arbitrary retained diagnostics.
     *
     * @param  array<string,mixed>  $details
     * @return array<string,mixed>
     */
    public static function publicFailureEvidence(array $details): array
    {
        $representation = is_array($details['representation_failure'] ?? null)
            ? self::representationFailureContext($details['representation_failure']) : [];

        $download = isset($details['openapi_timeout_seconds'])
            ? array_intersect_key(self::safeContext($details), array_flip([
                'openapi_timeout_seconds', 'failure_origin', 'failure_stage', 'request_not_sent', 'remote_http_status',
            ])) : [];

        return [...$download, ...self::resourceLimitContext($details),
            ...($representation === [] ? [] : ['representation_failure' => $representation])];
    }

    /** @param array<string, mixed> $details */
    public static function nextStep(string $code, array $details = [], ?string $operation = null): string
    {
        return match ($code) {
            'oauth_link_required', 'oauth_reconnect_required', 'oauth_scope_required' => __('Open Your connection for this Target and complete the requested provider authorization. Reconcile any unknown tool outcome before trying the tool again.'),
            'oauth_registration_unconfirmed' => __('Check the provider for the existing client registration. Recover its details instead of replaying an uncertain registration.'),
            'oauth_refresh_pending', 'oauth_callback_pending' => __('Check Your connection. Start a new explicit authorization when needed; do not repeat an uncertain remote operation.'),
            'oauth_provider_required', 'oauth_profile_changed' => __('Ask an authorized Target administrator to discover and review the current provider configuration.'),
            'oauth_token_acquisition_pending' => __('Check the Target service credential and provider response time. No API operation was sent; a new authorized request may be attempted when the service token is available.'),
            'invalid_client' => self::oauthClientNextStep($details),
            'oauth_client_metadata_unavailable' => __('Check the Gateway host network and HTTPS response from the approved ChatGPT client metadata and JWKS URLs. Do not weaken cryptographic client authentication.'),
            'request_failed' => self::hasOAuthClientFailureContext($details, $operation)
                ? self::oauthClientNextStep($details)
                : __('Find the matching operation, error code, time and diagnostic reference in the Gateway logs.'),
            'network_failure' => self::networkNextStep($details),
            'tls_failure' => __('Check certificate validity, hostname/SNI and full certificate chain from the Gateway host. Do not disable TLS verification.'),
            'unsafe_target' => self::outboundNextStep($details),
            'missing_bridge' => __('Check that WP AI Bridge is installed, active and exposes its well-known OAuth metadata routes.'),
            'incompatible_metadata' => isset(self::safeContext($details)['outbound_rejection_reason'])
                ? self::outboundNextStep($details)
                : __('Compare the WordPress Bridge version, advertised OAuth endpoints and exact issuer/resource metadata.'),
            'revocation_pending', 'disconnect_pending', 'revocation_failed', 'revocation_uncertain' => __('Open Target Details → Connection and recovery. Resume only a step explicitly marked proven-not-sent. For unknown results, the Owner must remove the Gateway client approval in WordPress and complete attested reconciliation. A green Metadata check does not change this.'),
            'cancel_not_safe', 'cancel_verification_failed', 'cancel_verification_unavailable' => __('Do not assume Cancel succeeded. The Owner can finish a proven-not-sent revoke or independently reconcile the authorization at WordPress.'),
            'operation_unconfirmed' => (self::safeContext($details)['operation_kind'] ?? null) === 'ssh_verify'
                ? __('Reload Target Details to inspect current SSH verification status and compare the diagnostic reference with Gateway logs. Confirm the endpoint and pinned host key before starting another explicit Verify; no remote-revocation intent needs recovery.')
                : __('Reload Target Details to inspect the durable intent phase and use only the action offered there. Do not blindly resubmit remote operations.'),
            'revocation_conflict' => __('Reload current Target details and reconcile the existing pending operation before another attempt.'),
            'refresh_unavailable' => __('Check the Gateway signing configuration and remote HTTPS reachability, then retry after the defined backoff.'),
            'refresh_ambiguous', 'refresh_pending' => __('Do not rotate the old token manually. Allow identified recovery to settle. If unresolved, follow the Owner-only remote-revocation and recovery procedure.'),
            'credential_unavailable' => __('Restore the correct Gateway encryption key or safely reauthorize according to the recovery procedure.'),
            'missing_credential', 'reconnect_required' => __('Complete the explicit authorization workflow for this Target.'),
            'authentication_failed', 'credential_invalid' => __('Review the SSH username and login secret in the Target configuration; verify the server host-key pin independently.'),
            'host_key_mismatch', 'tcp_peer_mismatch' => __('Verify the server host key and numeric destination out of band before trusting or reconnecting.'),
            'tcp_unreachable' => __('Check route, firewall, configured host and port, and the Gateway outbound SSH policy.'),
            'egress_denied' => isset($details['outbound_rejection_reason'])
                ? self::outboundNextStep($details)
                : __('Check route, firewall, configured host and port, and the Gateway outbound SSH policy.'),
            'connection_busy', 'rate_limited', 'admission_unavailable' => __('Wait for the existing attempt or the advertised limit to clear; avoid parallel retries.'),
            'timeout_unsupported' => __('Ask the Owner to qualify and adjust the PHP worker, reverse-proxy and MCP client deadlines before selecting a long synchronous command. Use retained SSH Jobs if those hops cannot support it.'),
            'ssh_output_collector_unavailable' => __('Review the installed phpseclib SSH2 stdout/stderr callback contract and restore the supported library version before retrying.'),
            'job_identity_unverified' => __('Retain the Job record. Verify the original peer, account and private Job artifact before any remote follow-up; never replay the launch.'),
            'job_attempt_retired', 'dispatch_lease_expired' => __('Inspect the retained attempt state and diagnostic evidence. An expired or retired attempt must not dispatch.'),
            'job_state_unconfirmed' => __('Poll this same Job after restoring the authorized route. Do not infer completion or re-launch.'),
            'outcome_unknown' => __('Inspect the remote state and any transfer receipt before deciding whether another command or write is safe.'),
            'downstream_rejected' => __('A downstream MCP Tool reported an error but its provider cause may be unavailable. Use the diagnostic reference in authorized Admin Activity or the operation-diagnostics-read MCP Tool to inspect the original observed error. If the upstream Adapter stripped the provider cause, inspect Bridge/WordPress. Reconcile uncertain remote effects before any retry.'),
            'request_query_too_large' => __('Use provider-supported filters, pagination or a documented body-based operation, or ask the Owner to qualify the configured API query budget. Do not change the HTTP method or replay an uncertain operation automatically.'),
            'document_graph_budget_exhausted' => __('Use a smaller provider-published description or ask the Owner to qualify the aggregate document budget. Available catalog items may still be usable; unresolved references do not prove that operations are absent.'),
            'response_too_large' => in_array($operation, ['arvan-api-catalog', 'rest-api-catalog'], true)
                ? __('Use a smaller provider-published OpenAPI document, or ask the Owner to qualify its document budget. Catalog pagination begins after loading the description and cannot reduce the source document size.')
                : __('Reduce the payload or use a supported bounded transfer mode. Do not disable resource limits.'),
            'file_too_large' => __('Reduce the payload or use a supported bounded transfer mode. Do not disable resource limits.'),
            'script_cleanup_unconfirmed' => __('Inspect the original private staging locator and recorded cleanup evidence. Do not replay the completed script merely to clean up.'),
            'script_preparation_failed' => __('Check the explicit interpreter, POSIX shell and writable private /var/tmp staging on the exact Target. Inspect any unconfirmed staging residue.'),
            'script_staging_failed', 'script_staging_identity_unverified' => __('Check SFTP support, current command/write authority and the shared exec/SFTP filesystem. Inspect the original staging locator; never launch unverified bytes.'),
            'transfer_timed_out' => __('Check network performance and supported operation budgets before a safe new attempt.'),
            'duplicate_target_id' => __('Choose a unique stable Target ID. Do not automatically retry the same registration request.'),
            'invalid_ssh_host', 'invalid_ssh_port', 'invalid_ssh_username' => __('Correct the indicated SSH host, port or Unix login username. Registration is local; verify network connectivity separately.'),
            'invalid_ssh_host_key' => __('Obtain the SSH server public host key from a trusted independent channel and paste one canonical OpenSSH host-key line.'),
            'registration_credential_invalid' => __('Re-enter a valid SSH password or private key. Login secrets are never repopulated after an error.'),
            'registration_storage_failed' => __('Inspect the diagnostic reference and Gateway database/encryption health. Confirm whether the Target already exists before trying again.'),
            'reverse_route_not_approved' => __('Check the installed NL operator allowlist against the exact Target ID, listener port and tunnel identity. Do not enable arbitrary loopback access.'),
            'reverse_listener_conflict' => __('Choose an independent NL loopback port per Target and update the separate operator approval before registration or reconfiguration.'),
            'reverse_listener_unavailable' => __('On the approved test host, inspect the restricted outbound OpenSSH tunnel, local loopback port, systemd status and logs; do not switch to an unverified listener or retry an effectful Job.'),
            'relay_unavailable' => __('Check that the selected Relay is enabled and its OpenSSH SOCKS5 tunnel or configuration Relay service is reachable. Retry the Target or explicitly select another Relay; do not automatically use Direct.'),
            'relay_disabled' => __('Ask the Owner to re-enable the Relay or explicitly change the Target route. Do not resume stale SSH Jobs.'),
            'relay_reverse_conflict' => __('Select either the shared Connection Relay or the existing approved Reverse SSH route. Do not combine them.'),
            'probe_auth_query_conflict' => __('Remove the conflicting authentication parameter from the verification URI; use the configured credential field instead.'),
            'document_auth_query_conflict' => __('Remove the conflicting authentication parameter from the Description URL; use the configured credential field to supply its value. Keep unrelated routing parameters.'),
            'invalid_input' => __('Correct the indicated input or tool parameters.'),
            'forbidden', 'target_not_found' => __('Ask the Owner to review user capability and selected Target scope; do not expose an unauthorized Target.'),
            'target_paused' => __('Ask the Owner to resume this Target. Stored connection and permissions are unchanged.'),
            'server_error', 'file_unavailable' => __('Look up the diagnostic reference in authorized Admin Activity or operation-diagnostics-read. Inspect the owning component if its original cause was not received.'),
            default => __('Find the matching operation, error code, time and diagnostic reference in the Gateway logs.'),
        };
    }

    /** @param array<string, mixed> $details */
    private static function hasOAuthClientFailureContext(array $details, ?string $operation): bool
    {
        // request_failed is shared across connectors. Never reclassify it
        // from an OAuth-shaped field without the owning OAuth operation and
        // the server-authored, allowlisted authentication evidence.
        return in_array($operation, [
            'oauth-token-refresh', 'oauth-token-refresh-recovery',
            'oauth-token-authorization-code', 'oauth-token-revoke', 'oauth-token-unknown',
        ], true) && isset(self::safeContext($details)['oauth_failure_reason']);
    }

    /** @param array<string, mixed> $details */
    private static function oauthClientNextStep(array $details): string
    {
        return match (self::safeContext($details)['oauth_failure_reason'] ?? null) {
            'assertion_key_id_unavailable' => __('The asserted key ID is absent from the current approved JWKS. Check client key rotation, metadata reachability and the JWKS refresh cache; do not disable signature verification.'),
            'assertion_signature_invalid', 'assertion_verification_failed' => __('Compare the client assertion signing key against the approved OAuth client JWKS. Check recently rotated keys and key material; do not revoke all consents without evidence.'),
            'assertion_time_invalid', 'assertion_lifetime_invalid' => __('Verify NTP synchronization on the Gateway and the client assertion issue/expiry window. The client must issue a fresh assertion.'),
            'assertion_audience_invalid' => __('Compare the assertion audience with the exact Gateway OAuth issuer and token/revocation endpoints.'),
            'assertion_replayed' => __('Use a fresh, unique client assertion ID for each request; do not replay a previous signed assertion.'),
            'malformed_assertion_header', 'unsupported_assertion_header', 'verified_header_mismatch' => __('Check the client JWT encoding and signed header, including an approved RS256 algorithm and recognized key ID.'),
            'assertion_missing_or_invalid_type', 'conflicting_authentication_methods' => __('Check that the OAuth client uses exactly its registered authentication method and supplies a fresh well-formed client assertion.'),
            'assertion_claims_invalid' => __('Check the signed client assertion issuer, subject, unique ID and required claims against the registered client identity.'),
            'client_id_missing_or_invalid' => __('Check that the OAuth request supplies the exact approved, bounded client ID. Do not create replacement credentials before identifying the mismatch.'),
            'profile_lookup_failed', 'unexpected_authentication_failure', 'unhandled_exception' => __('Inspect the recorded exception class and the Gateway database, PHP and dependency health for this correlation ID. Do not assume a client credential was revoked.'),
            'client_profile_unavailable', 'authentication_strategy_unsupported' => __('Check the configured OAuth client identity, enabled profile and stored generation without changing existing user grants.'),
            'secret_mismatch_or_client_unavailable', 'secret_method_or_format_invalid' => __('For a DCR client, verify the original registered client identity and client_secret_post method. Do not log or expose the client secret.'),
            'metadata_temporarily_unavailable' => __('Check outbound HTTPS reachability of the approved OAuth client metadata/JWKS endpoints and retry only after the temporary dependency failure clears.'),
            default => __('Use the correlation ID to inspect the trusted OAuth authentication stage and reason; check the approved client identity, signing keys and request method. A 401 alone does not prove token expiry.'),
        };
    }

    /** @param array<string, mixed> $details */
    private static function networkSummary(array $details): string
    {
        return match (self::safeContext($details)['failure_stage'] ?? null) {
            'dns_lookup' => __('Gateway DNS resolution failed before the destination could be reached.'),
            'dns_timeout' => __('Gateway DNS resolution timed out before the destination could be reached.'),
            'request_timeout' => __('The request timed out before the complete response arrived.'),
            'deadline_before_dispatch' => __('The remaining operation time expired before this request could be sent.'),
            'tcp_connect' => __('The Gateway could not establish a TCP connection to the remote destination.'),
            default => __('Network communication with the remote service failed. Check the recorded failure stage for the observed cause.'),
        };
    }

    /** @param array<string, mixed> $details */
    private static function networkNextStep(array $details): string
    {
        if (isset($details['openapi_timeout_seconds']) && ($details['failure_stage'] ?? null) === 'request_timeout') {
            return __('OpenAPI download timed out. Check the Relay or network route and the OpenAPI timeout for this Target.');
        }

        return match (self::safeContext($details)['failure_stage'] ?? null) {
            'dns_lookup', 'dns_timeout' => __('Check the Gateway host DNS settings, effective A/AAAA records and local resolver access (/etc/resolv.conf and /etc/hosts). On restricted LSAPI hosting, open_basedir may block those files. Do not bypass destination protections.'),
            'tcp_connect' => __('Check the Target host and port, the Gateway outbound firewall and actual network route. Do not bypass destination policy.'),
            'request_timeout' => __('Check the Gateway request deadline, downstream service responsiveness, proxy and network latency before retrying an operation known to be safe.'),
            default => __('Inspect the logged failure stage and Gateway DNS for the selected connector. HTTPS needs outbound TCP 443 and valid TLS; SSH uses the registered TCP port and independently pinned host key. Review network routing and timeouts without weakening trust protections.'),
        };
    }

    /** @param array<string, mixed> $details */
    private static function outboundSummary(array $details): string
    {
        $safe = self::safeContext($details);
        $reason = $safe['outbound_rejection_reason'] ?? null;

        if ($reason === 'dns_non_public') {
            $address = $safe['outbound_rejected_address'] ?? null;
            $kind = match ($safe['outbound_address_class'] ?? null) {
                'loopback' => __('loopback'),
                'private' => __('private-network'),
                'link_local' => __('link-local'),
                default => __('non-public'),
            };

            if (($safe['outbound_address_source'] ?? null) === 'literal') {
                return is_string($address)
                    ? __('The configured :kind IP address (:address) is blocked by Gateway policy.', ['kind' => $kind, 'address' => $address])
                    : __('The configured :kind IP address is blocked by Gateway policy.', ['kind' => $kind]);
            }

            return is_string($address)
                ? __('Gateway DNS resolved this hostname to a blocked :kind IP address (:address).', [
                    'kind' => $kind, 'address' => $address,
                ])
                : __('Gateway DNS resolved this hostname to a blocked :kind IP address.', ['kind' => $kind]);
        }

        return match ($reason) {
            'dns_no_address' => __('The Gateway resolver returned no A or AAAA address for this hostname.'),
            'dns_too_many_addresses' => __('The Gateway resolver returned more addresses than the connector safety policy permits.'),
            'dns_invalid_address' => __('The Gateway DNS result includes an invalid numeric address.'),
            'https_required' => __('The destination must use HTTPS.'),
            'unsupported_url_components' => __('The URL includes credentials, query parameters or a fragment that cannot be used for a Target origin.'),
            'invalid_url', 'invalid_host', 'invalid_path' => __('The URL or hostname is invalid or contains an ambiguous path.'),
            'origin_mismatch' => __('The remote endpoint advertises a different origin than the configured Target.'),
            'origin_not_allowed' => __('The remote URL origin is not authorized for this operation.'),
            default => __('The outbound security policy rejected this destination.'),
        };
    }

    /** @param array<string, mixed> $details */
    private static function outboundNextStep(array $details): string
    {
        $safe = self::safeContext($details);
        $reason = $safe['outbound_rejection_reason'] ?? null;

        return match ($reason) {
            'dns_non_public' => ($safe['outbound_address_source'] ?? null) === 'literal'
                ? __('Replace the configured numeric IP with a verified public address, or correct the intended endpoint. No DNS lookup occurred for this literal. Do not bypass SSRF protections.')
                : (($safe['outbound_address_class'] ?? null) === 'loopback'
                ? __('The destination is loopback. Replace a configured localhost IP or correct a Gateway /etc/hosts override after verifying the intended public address. Do not bypass SSRF protections.')
                : __('Check the Gateway host DNS resolver, local overrides (including /etc/hosts), and the authoritative A/AAAA records. Every returned IP must be publicly routable. Do not bypass SSRF protections.')),
            'dns_no_address' => __('Verify public A/AAAA records and the Gateway host DNS configuration. An empty answer does not prove the site is offline; fix DNS before retrying.'),
            'dns_too_many_addresses' => __('Review the hostname DNS records and reduce the answer set to the connector limit. Do not disable the public-IP policy.'),
            'dns_invalid_address' => __('Review the DNS answer set and Gateway resolver. Every permitted address must be a valid public IPv4 or IPv6 address.'),
            'https_required' => __('Enter the canonical https:// URL and configure a valid TLS certificate on the Target.'),
            'unsupported_url_components', 'invalid_url', 'invalid_host', 'invalid_path' => __('Enter only the canonical public HTTPS origin or supported site path; remove credentials, query strings, fragments and ambiguous path segments.'),
            'origin_mismatch', 'origin_not_allowed' => __('Verify that the advertised remote endpoint uses the same approved HTTPS origin as the configured Target. Do not follow an untrusted cross-origin redirect.'),
            default => __('Use a public HTTPS origin and review its DNS records and the Gateway outbound policy. Do not bypass SSRF protections.'),
        };
    }

    private static function identifier(string $value, int $max): string
    {
        $safe = preg_replace('/[^a-zA-Z0-9_.-]+/', '_', $value) ?? '';

        return substr($safe, 0, $max) ?: 'unspecified';
    }
}
