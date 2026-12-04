<?php

namespace Tests\Feature\Security;

use App\Domain\Targets\Target;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Support\OperationDiagnostics;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Tests\TestCase;

final class OperationDiagnosticsTest extends TestCase
{
    use RefreshDatabase;

    public function test_oauth_diagnostics_retain_bounded_authentication_reason_and_actionable_next_step(): void
    {
        $safe = OperationDiagnostics::safeContext([
            'oauth_failure_stage' => 'jwks_resolution',
            'oauth_failure_reason' => 'assertion_key_id_unavailable',
            'client_assertion' => 'SECRET_SENTINEL',
            'oauth_failure_stage_extra' => 'SECRET_SENTINEL',
            'oauth_failure_reason_invalid' => 'SECRET_SENTINEL',
        ]);
        self::assertSame('jwks_resolution', $safe['oauth_failure_stage']);
        self::assertSame('assertion_key_id_unavailable', $safe['oauth_failure_reason']);
        self::assertStringNotContainsString('SECRET_SENTINEL', json_encode($safe, JSON_THROW_ON_ERROR));
        self::assertStringContainsString('JWKS', OperationDiagnostics::nextStep('invalid_client', $safe));
        self::assertStringContainsString('authentication', strtolower(OperationDiagnostics::summary('invalid_client', $safe)));

        $unsafe = OperationDiagnostics::safeContext([
            'oauth_failure_stage' => str_repeat('z', 300),
            'oauth_failure_reason' => 'invalid value: token=SECRET_SENTINEL',
        ]);
        self::assertArrayNotHasKey('oauth_failure_stage', $unsafe);
        self::assertArrayNotHasKey('oauth_failure_reason', $unsafe);
        // A superficially safe identifier from a remote response is not
        // necessarily a trusted server-side authentication decision.
        $unrecognized = OperationDiagnostics::safeContext([
            'oauth_failure_stage' => 'unknown_provider_stage',
            'oauth_failure_reason' => 'secret_shaped_but_identifier_safe',
        ]);
        self::assertArrayNotHasKey('oauth_failure_stage', $unrecognized);
        self::assertArrayNotHasKey('oauth_failure_reason', $unrecognized);
    }

    public function test_request_failed_guidance_requires_both_oauth_operation_and_trusted_reason(): void
    {
        $details = OperationDiagnostics::safeContext([
            'oauth_failure_stage' => 'client_profile',
            'oauth_failure_reason' => 'profile_lookup_failed',
            'exception_class' => \RuntimeException::class,
            'client_assertion' => 'SENSITIVE_ASSERTION',
        ]);

        self::assertStringContainsString('OAuth client authentication failed',
            OperationDiagnostics::summary('request_failed', $details, 'oauth-token-refresh'));
        self::assertStringContainsString('Gateway database, PHP and dependency health',
            OperationDiagnostics::nextStep('request_failed', $details, 'oauth-token-refresh'));
        self::assertStringNotContainsString('SENSITIVE_ASSERTION',
            OperationDiagnostics::nextStep('request_failed', $details, 'oauth-token-refresh'));

        $genericSummary = OperationDiagnostics::summary('request_failed');
        $genericNextStep = OperationDiagnostics::nextStep('request_failed');
        foreach ([
            [[], 'oauth-token-refresh'],
            [$details, 'ssh-file-read'],
            [$details, null],
            [['oauth_failure_reason' => 'unrecognized_remote_reason'], 'oauth-token-refresh'],
        ] as [$context, $operation]) {
            self::assertSame($genericSummary,
                OperationDiagnostics::summary('request_failed', $context, $operation));
            self::assertSame($genericNextStep,
                OperationDiagnostics::nextStep('request_failed', $context, $operation));
        }
    }

    public function test_safe_diagnostics_log_only_whitelisted_fields_and_a_lookup_reference(): void
    {
        Log::spy();
        $target = $this->target();
        $reference = OperationDiagnostics::failure('wordpress-disconnect', 'network_failure', $target, [
            'failure_stage' => 'dns_timeout',
            'http_status' => 503,
            'pre_dispatch' => true,
            'failure_origin' => 'gateway_response',
            'phase' => 'content_length',
            'limit_bytes' => 1024,
            'observed_bytes' => 2048,
            'retry_safe' => false,
            'invalid_origin' => 'PRIVATE_ORIGIN_MUST_NOT_LOG',
            'token' => 'VERY_SECRET_TOKEN_MUST_NOT_LOG',
            'url' => 'https://site.example.test/secret/path',
            'raw_exception' => 'Bearer PRIVATE_JWT',
            'error_body' => 'PRIVATE_REMOTE_RESPONSE',
        ]);

        self::assertTrue(Str::isUuid($reference));
        Log::shouldHaveReceived('warning')->once()
            ->withArgs(static function (string $message, array $context) use ($reference, $target): bool {
                $json = json_encode($context, JSON_THROW_ON_ERROR);

                return $message === 'Gateway operation failure.'
                    && $context['correlation_id'] === $reference
                    && $context['operation'] === 'wordpress-disconnect'
                    && $context['error_code'] === 'network_failure'
                    && $context['failure_stage'] === 'dns_timeout'
                    && $context['failure_origin'] === 'gateway_response'
                    && $context['response_phase'] === 'content_length'
                    && $context['limit_bytes'] === 1024
                    && $context['observed_bytes'] === 2048
                    && $context['retry_safe'] === false
                    && $context['remote_http_status'] === 503
                    && $context['request_not_sent'] === true
                    && $context['target_id'] === $target->target_id
                    && ! str_contains($json, 'VERY_SECRET_TOKEN_MUST_NOT_LOG')
                    && ! str_contains($json, 'PRIVATE_JWT')
                    && ! str_contains($json, 'site.example.test')
                    && ! str_contains($json, 'PRIVATE_REMOTE_RESPONSE')
                    && ! str_contains($json, 'PRIVATE_ORIGIN_MUST_NOT_LOG');
            });

        self::assertStringContainsString('DNS', OperationDiagnostics::nextStep('network_failure'));
        self::assertStringContainsString('revocation', OperationDiagnostics::summary('revocation_pending'));
    }

    public function test_byte_count_diagnostics_preserve_large_nonnegative_integer_evidence(): void
    {
        $safe = OperationDiagnostics::safeContext([
            'limit_bytes' => 1099511627777, 'observed_bytes' => PHP_INT_MAX,
        ]);
        self::assertSame(1099511627777, $safe['limit_bytes']);
        self::assertSame(PHP_INT_MAX, $safe['observed_bytes']);
        $invalid = OperationDiagnostics::safeContext(['limit_bytes' => -1, 'observed_bytes' => '42']);
        self::assertArrayNotHasKey('limit_bytes', $invalid);
        self::assertArrayNotHasKey('observed_bytes', $invalid);
    }

    public function test_relay_guidance_describes_native_ssh_without_obsolete_host_attestation(): void
    {
        $unavailable = OperationDiagnostics::nextStep('relay_unavailable');
        self::assertStringContainsString('OpenSSH SOCKS5', $unavailable);
        self::assertStringContainsString('select another Relay', $unavailable);
        self::assertStringNotContainsString('isolation', $unavailable);
        self::assertStringNotContainsString('egress policy', $unavailable);

        $disabled = OperationDiagnostics::nextStep('relay_disabled');
        self::assertStringContainsString('re-enable the Relay', $disabled);
        self::assertStringNotContainsString('host policy', $disabled);
    }

    public function test_shared_unsafe_target_guidance_is_specific_without_leaking_untrusted_context(): void
    {
        $details = [
            'outbound_rejection_reason' => 'dns_non_public',
            'outbound_rejected_address' => '127.0.0.1',
            'outbound_address_class' => 'loopback',
            'failure_stage' => 'dns_lookup',
            'retry_safe' => true,
            'raw_query' => 'Bearer NEVER_INCLUDE_THIS',
        ];

        $safe = OperationDiagnostics::safeContext($details);
        self::assertSame('127.0.0.1', $safe['outbound_rejected_address']);
        self::assertSame('dns_non_public', $safe['outbound_rejection_reason']);
        self::assertArrayNotHasKey('raw_query', $safe);
        self::assertStringContainsString('127.0.0.1', OperationDiagnostics::summary('unsafe_target', $safe));
        self::assertStringContainsString('/etc/hosts', OperationDiagnostics::nextStep('unsafe_target', $safe));
        self::assertStringContainsString('SSRF', OperationDiagnostics::nextStep('unsafe_target', $safe));

        $malicious = OperationDiagnostics::safeContext([
            'outbound_rejection_reason' => 'evil_reason',
            'outbound_rejected_address' => "127.0.0.1\nAuthorization: secret",
            'outbound_address_class' => 'private',
        ]);
        self::assertArrayNotHasKey('outbound_rejection_reason', $malicious);
        self::assertArrayNotHasKey('outbound_rejected_address', $malicious);
        self::assertSame('The outbound security policy rejected this destination.',
            OperationDiagnostics::summary('unsafe_target', $malicious));

        $invented = OperationDiagnostics::safeContext([
            'outbound_rejection_reason' => 'dns_non_public',
            'outbound_rejected_address' => '8.8.8.8',
        ]);
        self::assertArrayNotHasKey('outbound_rejected_address', $invented);

        self::assertStringContainsString('A or AAAA',
            OperationDiagnostics::summary('unsafe_target', ['outbound_rejection_reason' => 'dns_no_address']));
        self::assertStringContainsString('HTTPS',
            OperationDiagnostics::summary('unsafe_target', ['outbound_rejection_reason' => 'https_required']));
        self::assertStringContainsString('DNS', OperationDiagnostics::nextStep('unsafe_target'));
    }

    public function test_literal_and_dns_rejections_have_distinct_actionable_warnings(): void
    {
        foreach (['unsafe_target', 'egress_denied'] as $code) {
            foreach (['127.0.0.1' => 'loopback', '10.0.0.2' => 'private'] as $address => $kind) {
                $base = [
                    'outbound_rejection_reason' => 'dns_non_public',
                    'outbound_rejected_address' => $address,
                    'outbound_address_class' => $kind,
                ];
                $literal = [...$base, 'outbound_address_source' => 'literal', 'failure_stage' => 'admission'];
                $dns = [...$base, 'outbound_address_source' => 'dns', 'failure_stage' => 'dns_lookup'];

                self::assertSame('literal', OperationDiagnostics::safeContext($literal)['outbound_address_source']);
                self::assertSame('dns', OperationDiagnostics::safeContext($dns)['outbound_address_source']);
                self::assertStringContainsString('configured', OperationDiagnostics::summary($code, $literal));
                self::assertStringNotContainsString('DNS resolved', OperationDiagnostics::summary($code, $literal));
                self::assertStringNotContainsString('/etc/hosts', OperationDiagnostics::nextStep($code, $literal));
                self::assertStringContainsString('DNS resolved', OperationDiagnostics::summary($code, $dns));
                self::assertStringContainsString('/etc/hosts', OperationDiagnostics::nextStep($code, $dns));
            }
        }
        $invented = OperationDiagnostics::safeContext([
            'outbound_rejection_reason' => 'dns_non_public',
            'outbound_rejected_address' => '8.8.8.8',
            'outbound_address_source' => 'literal',
        ]);
        self::assertArrayNotHasKey('outbound_rejected_address', $invented);
        self::assertArrayNotHasKey('outbound_address_source', $invented);
        self::assertStringNotContainsString('8.8.8.8',
            OperationDiagnostics::summary('unsafe_target', $invented));
    }

    public function test_incompatible_metadata_uses_policy_details_only_when_trusted_and_preserves_machine_code(): void
    {
        foreach ([
            ['origin_mismatch', null, 'different origin'],
            ['dns_non_public', '127.0.0.1', 'blocked'],
        ] as [$reason, $address, $expected]) {
            $details = ['outbound_rejection_reason' => $reason];
            if ($address !== null) {
                $details['outbound_rejected_address'] = $address;
                $details['outbound_address_class'] = 'loopback';
                $details['outbound_address_source'] = 'dns';
            }
            self::assertStringContainsString($expected,
                OperationDiagnostics::summary('incompatible_metadata', $details));
            self::assertStringNotContainsString('metadata is incompatible or returned',
                OperationDiagnostics::summary('incompatible_metadata', $details));
            self::assertNotSame('', OperationDiagnostics::nextStep('incompatible_metadata', $details));
        }
        self::assertStringContainsString('metadata is incompatible',
            OperationDiagnostics::summary('incompatible_metadata'));
        self::assertStringContainsString('Compare the WordPress Bridge',
            OperationDiagnostics::nextStep('incompatible_metadata'));
    }

    public function test_shared_network_and_ssh_egress_guidance_keeps_transport_specific_evidence(): void
    {
        $ssh = [
            'outbound_rejection_reason' => 'dns_non_public',
            'outbound_rejected_address' => '127.0.0.1',
            'outbound_address_class' => 'loopback',
            'failure_stage' => 'dns_lookup',
        ];
        self::assertStringContainsString('127.0.0.1', OperationDiagnostics::summary('egress_denied', $ssh));
        self::assertStringContainsString('/etc/hosts', OperationDiagnostics::nextStep('egress_denied', $ssh));

        self::assertStringContainsString('DNS', OperationDiagnostics::summary('network_failure', [
            'failure_stage' => 'dns_timeout',
        ]));
        self::assertStringContainsString('DNS', OperationDiagnostics::nextStep('network_failure', [
            'failure_stage' => 'dns_lookup',
        ]));
        self::assertStringContainsString('TCP', OperationDiagnostics::summary('network_failure', [
            'failure_stage' => 'tcp_connect',
        ]));
        self::assertStringContainsString('connector', OperationDiagnostics::nextStep('network_failure'));
        self::assertStringContainsString('address', OperationDiagnostics::summary('egress_denied', [
            'outbound_rejection_reason' => 'dns_too_many_addresses',
        ]));
    }

    public function test_mcp_activity_failure_uses_same_correlation_id_in_structured_log(): void
    {
        Log::spy();
        $reference = (string) Str::uuid();
        $target = $this->target();
        app(ActivityRecorder::class)->record(
            $reference, 'ssh-file-write', 'unknown', $target, 'outcome_unknown',
        );

        $this->assertDatabaseHas('activity_events', [
            'correlation_id' => $reference,
            'operation' => 'ssh-file-write',
            'outcome' => 'unknown',
            'error_code' => 'outcome_unknown',
        ]);
        Log::shouldHaveReceived('warning')->once()
            ->withArgs(static fn (string $message, array $context): bool => $message === 'Gateway operation failure.'
                && $context['correlation_id'] === $reference
                && $context['operation'] === 'ssh-file-write'
                && $context['retry_safe'] === false);
    }

    public function test_all_http_routes_have_a_server_lookup_reference_without_exposing_it_in_bodies(): void
    {
        $login = $this->get('/admin/login')->assertOk();
        $id = $login->headers->get('X-Correlation-ID');
        self::assertTrue(is_string($id) && Str::isUuid($id));
        self::assertStringNotContainsString($id, $login->getContent());

        $missing = $this->get('/this-route-does-not-exist')->assertNotFound();
        self::assertTrue(Str::isUuid((string) $missing->headers->get('X-Correlation-ID')));

        $mcp = $this->post('/mcp', ['jsonrpc' => '2.0', 'method' => 'ping', 'id' => 1])
            ->assertUnauthorized();
        self::assertTrue(Str::isUuid((string) $mcp->headers->get('X-Correlation-ID')));
    }

    private function target(): Target
    {
        return Target::query()->create([
            'target_id' => 'diagnostic-target',
            'display_name' => 'Diagnostic target',
            'connector_type' => 'ssh_direct',
        ]);
    }
}
