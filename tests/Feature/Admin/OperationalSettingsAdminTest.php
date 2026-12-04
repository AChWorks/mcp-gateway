<?php

namespace Tests\Feature\Admin;

use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshFileRuntime;
use App\Infrastructure\Http\DnsResolver;
use App\Infrastructure\Http\OutboundRequestException;
use App\Infrastructure\Http\SafeHttpClient;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

final class OperationalSettingsAdminTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return ['1.1.1.1'];
            }
        });
        Http::preventStrayRequests();
    }

    public function test_guest_and_nonowner_cannot_view_or_change_gateway_operational_settings(): void
    {
        $this->get('/admin/operations')->assertAdminRedirect('/admin/login');

        foreach (['administrator', 'operator', 'viewer'] as $role) {
            $this->actingAs($this->account($role))
                ->get('/admin/operations')
                ->assertForbidden();
            $this->put('/admin/operations', [
                'version' => '0',
                'values' => ['wp_response_kib' => '256', 'wp_readonly_response_kib' => '512'],
                'current_password' => 'CorrectHorse!234',
            ])->assertForbidden();
        }
        self::assertSame(0, DB::table('operational_settings')->where('id', 1)->value('version'));
        self::assertSame(0, DB::table('operational_setting_changes')->count());
    }

    public function test_operator_settings_form_is_grouped_but_preserves_every_audited_allowlist_input(): void
    {
        $this->actingAs($this->account('owner'));
        $html = $this->get('/admin/operations')->assertOk()
            ->assertSee('WordPress responses')
            ->assertSee('WordPress connection deadlines')
            ->assertSee('SSH whole-file transfer')
            ->assertSee('Detached SSH Jobs')
            ->assertSee('Target Batch execution')
            ->assertSee('Active children across the Gateway')
            ->assertSee('Outbound DNS compatibility preflight')
            ->assertSee('/etc/resolv.conf')
            ->assertSee('/etc/hosts')
            ->assertSee('Use default')
            ->assertSee('Settings revision')
            ->getContent();
        $dom = new \DOMDocument;
        $previous = libxml_use_internal_errors(true);
        $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        $xpath = new \DOMXPath($dom);
        self::assertSame(1, (int) $xpath->evaluate('count(//form[contains(@class,"operations-form")])'));
        self::assertSame(9, (int) $xpath->evaluate('count(//fieldset[contains(@class,"operations-group") and not(contains(@class,"operations-confirmation"))])'));
        self::assertSame(count(OperationalSettings::allowed()), (int) $xpath->evaluate('count(//div[contains(@class,"operations-setting") and contains(@class,"field")])'));
        self::assertSame(count(OperationalSettings::allowed()), (int) $xpath->evaluate('count(//input[@type="number"][starts-with(@name,"values[")])'));
        self::assertSame(count(OperationalSettings::allowed()), (int) $xpath->evaluate('count(//button[@data-clear-setting])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//input[@type="password"][@name="current_password"][@required])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//input[@type="hidden"][@name="version"])'));
        foreach (array_keys(OperationalSettings::allowed()) as $key) {
            self::assertSame(1, (int) $xpath->evaluate('count(//input[@name="values['.$key.']"])'));
        }
    }

    public function test_new_capacity_settings_are_independent_audited_and_preserved_by_older_open_forms(): void
    {
        $owner = $this->account('owner');
        $this->actingAs($owner);
        $settings = new OperationalSettings;
        self::assertSame(1024 * 1024, $settings->wpAbilityInputBytes());
        self::assertSame(1024, $settings->dcrRegistrationCapacity());

        $values = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        $values['wp_ability_input_kib'] = '2048';
        $values['dcr_registration_capacity'] = '1536';
        $this->put('/admin/operations', [
            'version' => '0', 'values' => $values,
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        self::assertSame(2048 * 1024, (new OperationalSettings)->wpAbilityInputBytes());
        self::assertSame(1536, (new OperationalSettings)->dcrRegistrationCapacity());
        self::assertEqualsCanonicalizing(['wp_ability_input_kib', 'dcr_registration_capacity'],
            DB::table('operational_setting_changes')->pluck('setting_key')->all());

        // Last released full (20-field) form must not clear either new setting.
        $olderForm = array_fill_keys(array_slice(array_keys(OperationalSettings::allowed()), 0, 20), '');
        $this->put('/admin/operations', [
            'version' => '1', 'values' => $olderForm,
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        self::assertSame(2048 * 1024, (new OperationalSettings)->wpAbilityInputBytes());
        self::assertSame(1536, (new OperationalSettings)->dcrRegistrationCapacity());
        self::assertSame(1, (int) DB::table('operational_settings')->value('version'));

        $values['wp_ability_input_kib'] = '';
        $values['dcr_registration_capacity'] = '';
        $this->put('/admin/operations', [
            'version' => '1', 'values' => $values,
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        self::assertSame(1024 * 1024, (new OperationalSettings)->wpAbilityInputBytes());
        self::assertSame(1024, (new OperationalSettings)->dcrRegistrationCapacity());
    }

    public function test_capacity_settings_reject_out_of_range_and_unknown_keys(): void
    {
        $this->actingAs($this->account('owner'));
        $values = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        $values['wp_ability_input_kib'] = '4097';
        $this->put('/admin/operations', [
            'version' => '0', 'values' => $values, 'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('values.wp_ability_input_kib');
        $values['wp_ability_input_kib'] = '';
        $values['dcr_registration_capacity'] = '65537';
        $this->put('/admin/operations', [
            'version' => '0', 'values' => $values, 'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('values.dcr_registration_capacity');
        $values['dcr_registration_capacity'] = '';
        $values['unregistered_setting'] = '1';
        $this->put('/admin/operations', [
            'version' => '0', 'values' => $values, 'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('values');
        self::assertSame(0, (int) DB::table('operational_settings')->value('version'));
    }

    public function test_owner_batch_resource_controls_are_effective_audited_and_preserve_old_open_forms(): void
    {
        config()->set('batch.max_parallelism', 7);
        config()->set('batch.global_active', 8);
        config()->set('batch.user_active', 3);
        config()->set('batch.worker_max_children', 14);
        config()->set('batch.worker_max_seconds', 75);
        $this->actingAs($this->account('owner'));
        $defaults = (new OperationalSettings)->batchLimits();
        self::assertSame([
            'max_parallelism' => 7, 'global_active' => 8,
            'user_active' => 3, 'worker_max_children' => 14, 'worker_max_seconds' => 75,
        ], $defaults);

        $values = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        $expected = [
            'batch_max_parallelism' => 11, 'batch_global_active' => 9, 'batch_user_active' => 5,
            'batch_worker_max_children' => 25, 'batch_worker_max_seconds' => 180,
        ];
        foreach ($expected as $key => $value) {
            $values[$key] = (string) $value;
        }
        $this->put('/admin/operations', [
            'version' => '0', 'values' => $values, 'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        self::assertSame([
            'max_parallelism' => 11, 'global_active' => 9, 'user_active' => 5,
            'worker_max_children' => 25, 'worker_max_seconds' => 180,
        ], (new OperationalSettings)->batchLimits());
        self::assertEqualsCanonicalizing(array_keys($expected),
            DB::table('operational_setting_changes')->pluck('setting_key')->all());
        $html = $this->get('/admin/operations')->assertOk()->getContent();
        self::assertStringContainsString('Target Batch execution', $html);
        self::assertStringContainsString('Active children across the Gateway', $html);
        foreach ($expected as $key => $value) {
            self::assertStringContainsString('name="values['.$key.']"', $html);
            self::assertSame($value, (int) DB::table('operational_settings')->value($key));
        }

        // The 22-input Package A form remains valid and cannot silently clear
        // the newly introduced Batch settings, even if an older tab is saved.
        $older = array_fill_keys(array_slice(array_keys(OperationalSettings::allowed()), 0, 22), '');
        $this->put('/admin/operations', [
            'version' => '1', 'values' => $older, 'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        self::assertSame(1, (int) DB::table('operational_settings')->value('version'));
        self::assertSame(11, (new OperationalSettings)->batchLimits()['max_parallelism']);

        foreach ($expected as $key => $value) {
            $values[$key] = '';
        }
        $this->put('/admin/operations', [
            'version' => '1', 'values' => $values, 'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        self::assertSame($defaults, (new OperationalSettings)->batchLimits());
        self::assertSame(2, (int) DB::table('operational_settings')->value('version'));
    }

    public function test_batch_limits_reject_invalid_values_without_partial_audit(): void
    {
        $this->actingAs($this->account('owner'));
        $values = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        foreach (['batch_max_parallelism', 'batch_global_active', 'batch_user_active',
            'batch_worker_max_children', 'batch_worker_max_seconds'] as $key) {
            $values[$key] = '0';
            $this->put('/admin/operations', [
                'version' => '0', 'values' => $values, 'current_password' => 'CorrectHorse!234',
            ])->assertSessionHasErrors('values.'.$key);
            $values[$key] = '';
        }
        $values['batch_worker_max_seconds'] = '86401';
        $this->put('/admin/operations', [
            'version' => '0', 'values' => $values, 'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('values.batch_worker_max_seconds');
        self::assertSame(0, (int) DB::table('operational_settings')->value('version'));
        self::assertSame(0, DB::table('operational_setting_changes')->count());
    }

    public function test_owner_can_set_both_finite_response_budgets_and_reset_them_without_redeploy(): void
    {
        config()->set('bridge.http.max_response_bytes', 65537);
        config()->set('bridge.http.readonly_tool_max_response_bytes', 262144);
        $owner = $this->account('owner');
        $this->actingAs($owner)->get('/admin/operations')
            ->assertOk()
            ->assertSee('Operational settings')
            ->assertSee('Owner password')
            ->assertSee('Current effective')
            ->assertSee('Leave empty to restore the default');

        $settings = app(OperationalSettings::class);
        self::assertSame(65537, $settings->responseLimitBytes(false));
        self::assertSame(262144, $settings->responseLimitBytes(true));

        $this->put('/admin/operations', [
            'version' => '0',
            'values' => ['wp_response_kib' => '192', 'wp_readonly_response_kib' => '512'],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect(route('admin.operations.index'));

        self::assertSame(192 * 1024, (new OperationalSettings)->responseLimitBytes(false));
        self::assertSame(512 * 1024, (new OperationalSettings)->responseLimitBytes(true));
        self::assertSame(1, (int) DB::table('operational_settings')->value('version'));
        self::assertSame(2, DB::table('operational_setting_changes')->count());
        self::assertEqualsCanonicalizing(
            ['wp_response_kib', 'wp_readonly_response_kib'],
            DB::table('operational_setting_changes')->pluck('setting_key')->all(),
        );
        self::assertSame(1, (int) DB::table('operational_setting_changes')
            ->where('actor_user_id', $owner->getKey())->distinct()->count('actor_user_id'));
        self::assertSame(null, DB::table('operational_setting_changes')->value('previous_value'));

        // A different consumer/process (e.g. the next PHP-FPM request or
        // a new Artisan maintenance invocation) reads the same persisted
        // override; no stale env rewrite or global mutable singleton.
        $fresh = new OperationalSettings;
        self::assertSame(192 * 1024, $fresh->responseLimitBytes(false));
        self::assertSame(512 * 1024, $fresh->responseLimitBytes(true));

        $this->put('/admin/operations', [
            'version' => '1',
            'values' => ['wp_response_kib' => '', 'wp_readonly_response_kib' => ''],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect(route('admin.operations.index'));

        self::assertSame(65537, (new OperationalSettings)->responseLimitBytes(false));
        self::assertSame(262144, (new OperationalSettings)->responseLimitBytes(true));
        self::assertSame(2, (int) DB::table('operational_settings')->value('version'));
        self::assertSame(4, DB::table('operational_setting_changes')->count());
        self::assertSame(2, DB::table('operational_setting_changes')->whereNull('new_value')->count());
    }

    public function test_validated_owner_settings_apply_to_real_outbound_http_but_hard_limit_and_classification_remain_separate(): void
    {
        $owner = $this->account('owner');
        $this->actingAs($owner)->put('/admin/operations', [
            'version' => '0',
            'values' => ['wp_response_kib' => '192', 'wp_readonly_response_kib' => '512'],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();

        $body = str_repeat('a', 130 * 1024);
        Http::fake(fn (Request $request) => Http::response($body, 200));

        // Ordinary responses now permit 130 KiB (previously only 64 KiB).
        $client = app(SafeHttpClient::class);
        self::assertSame($body, $client->get('https://wp.example.test/metadata')->body);

        // 192 KiB ordinary budget still denies 200 KiB; a wider read-only
        // budget must be selected only explicitly by the trusted caller.
        $larger = str_repeat('b', 200 * 1024);
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(fn (Request $request) => Http::response($larger, 200));
        try {
            $client->get('https://wp.example.test/metadata');
            self::fail('Ordinary response bypassed the smaller operator budget.');
        } catch (OutboundRequestException $exception) {
            self::assertSame('response_too_large', $exception->reason);
            self::assertSame(192 * 1024, $exception->details['limit_bytes']);
        }
        self::assertSame($larger, $client->postJson('https://wp.example.test/wp-json/wp-ai-bridge/v1/mcp', [], [], 512 * 1024)->body);
    }

    public function test_admin_defaults_are_derived_from_runtime_without_rounding_configured_byte_budgets(): void
    {
        config()->set('bridge.http.max_response_bytes', 65537);
        config()->set('ssh.file_transfer.max_bytes', 8193);
        config()->set('bridge.http.connect_timeout_seconds', 7);
        config()->set('bridge.http.request_timeout_seconds', 4);
        $settings = new OperationalSettings;
        $defaults = $settings->defaults();
        self::assertSame(array_keys(OperationalSettings::allowed()), array_keys($defaults));
        self::assertSame($settings->responseLimitBytes(false), (int) ($defaults['wp_response_kib'] * 1024));
        self::assertSame($settings->sshTransferLimits()['max_bytes'], (int) ($defaults['ssh_transfer_max_kib'] * 1024));
        self::assertSame($settings->httpTimeoutsSeconds()['request'], $defaults['wp_request_timeout_seconds']);
        self::assertSame($settings->sshJobLimits()['max_active_per_user'], $defaults['ssh_job_max_active_per_user']);
        self::assertSame($settings->batchLimits()['global_active'], $defaults['batch_global_active']);
    }

    public function test_runtime_configured_byte_defaults_never_round_trip_through_floats(): void
    {
        config()->set('bridge.http.max_response_bytes', PHP_INT_MAX);
        config()->set('bridge.http.readonly_tool_max_response_bytes', PHP_INT_MAX - 1);
        config()->set('ssh.file_transfer.max_bytes', PHP_INT_MAX);
        $settings = new OperationalSettings;
        self::assertSame(PHP_INT_MAX, $settings->responseLimitBytes(false));
        self::assertSame(PHP_INT_MAX - 1, $settings->responseLimitBytes(true));
        self::assertSame(SshFileRuntime::MAX_EXACT_OFFSET, $settings->sshTransferLimits()['max_bytes']);
    }

    public function test_operator_capacity_above_former_file_and_response_clamps_is_preserved(): void
    {
        config()->set('bridge.file_input.max_bytes', 100663296);
        config()->set('ssh.file_transfer.max_bytes', 100663297);
        config()->set('bridge.http.buffered_max_response_bytes', 10 * 1048576);
        $settings = new OperationalSettings;
        self::assertSame(100663296, $settings->chatgptWordpressFileLimits()['max_bytes']);
        self::assertSame(100663297, $settings->sshTransferLimits()['max_bytes']);

        $this->actingAs($this->account('owner'))->put('/admin/operations', [
            'version' => '0',
            'values' => ['ssh_transfer_max_kib' => '98304', 'wp_response_kib' => '9216', 'wp_readonly_response_kib' => '11264'],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        $settings = new OperationalSettings;
        self::assertSame(100663296, $settings->sshTransferLimits()['max_bytes']);
        self::assertSame(9216 * 1024, $settings->responseLimitBytes(false));
        self::assertSame(11264 * 1024, $settings->responseLimitBytes(true));
        $this->get('/admin/operations')->assertOk()->assertSee('10485760')->assertSee('10,240.00');
        self::assertDatabaseHas('operational_setting_changes', ['setting_key' => 'ssh_transfer_max_kib', 'new_value' => 98304]);
    }

    public function test_owner_can_set_independent_ssh_rate_budgets_with_existing_version_audit_and_reset(): void
    {
        $owner = $this->account('owner');
        $this->actingAs($owner);
        $settings = new OperationalSettings;
        self::assertSame(30, $settings->sshCommandOperationsPerMinute());
        self::assertSame(30, $settings->sshFileOperationsPerMinute());
        $this->get('/admin/operations')->assertOk()
            ->assertSee('SSH command operations per Target per minute')
            ->assertSee('SFTP operations per Target per minute')
            ->assertSee('operations/min');

        $this->put('/admin/operations', [
            'version' => '0',
            'values' => ['ssh_command_operations_per_minute' => '4294967295', 'ssh_file_operations_per_minute' => '50000'],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        $fresh = new OperationalSettings;
        self::assertSame(4294967295, $fresh->sshCommandOperationsPerMinute());
        self::assertSame(50000, $fresh->sshFileOperationsPerMinute());
        self::assertDatabaseHas('operational_setting_changes', ['setting_key' => 'ssh_command_operations_per_minute',
            'previous_value' => null, 'new_value' => 4294967295, 'actor_user_id' => $owner->id]);
        self::assertDatabaseHas('operational_setting_changes', ['setting_key' => 'ssh_file_operations_per_minute',
            'previous_value' => null, 'new_value' => 50000, 'actor_user_id' => $owner->id]);
        $this->put('/admin/operations', [
            'version' => '1', 'values' => ['ssh_command_operations_per_minute' => '4294967296', 'ssh_file_operations_per_minute' => '0'],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors(['values.ssh_command_operations_per_minute', 'values.ssh_file_operations_per_minute']);
        $this->put('/admin/operations', [
            'version' => '0', 'values' => ['ssh_file_operations_per_minute' => '100'],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('version');
        $this->put('/admin/operations', [
            'version' => '1', 'values' => ['ssh_command_operations_per_minute' => null],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        self::assertSame(30, (new OperationalSettings)->sshCommandOperationsPerMinute());
        self::assertSame(50000, (new OperationalSettings)->sshFileOperationsPerMinute());
        self::assertDatabaseHas('operational_setting_changes', ['setting_key' => 'ssh_command_operations_per_minute',
            'previous_value' => 4294967295, 'new_value' => null]);
    }

    public function test_setting_delta_uses_current_key_catalog_without_version_specific_prefixes(): void
    {
        $this->actingAs($this->account('owner'));
        $this->put('/admin/operations', [
            'version' => '0', 'values' => ['batch_global_active' => '8', 'ssh_job_max_active_per_user' => '12'],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        $this->put('/admin/operations', [
            'version' => '1', 'values' => ['batch_global_active' => null, 'wp_response_kib' => '192'],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect()->assertSessionHasNoErrors();
        self::assertSame([
            'wp_response_kib' => 192, 'ssh_job_max_active_per_user' => 12,
        ], (new OperationalSettings)->state()['overrides']);
        $this->put('/admin/operations', [
            'version' => '1', 'values' => ['ssh_job_max_active_per_user' => '4'],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('version');
        self::assertSame(2, (int) DB::table('operational_settings')->value('version'));
    }

    public function test_invalid_and_stale_edits_fail_without_new_audit_or_loss_of_override(): void
    {
        $owner = $this->account('owner');
        $this->actingAs($owner)->put('/admin/operations', [
            'version' => '0',
            'values' => ['wp_response_kib' => '4294967296', 'wp_readonly_response_kib' => '512'],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('values.wp_response_kib');
        $this->put('/admin/operations', [
            'version' => '0',
            'values' => ['wp_response_kib' => '128', 'wp_readonly_response_kib' => '4294967296'],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('values.wp_readonly_response_kib');
        $this->put('/admin/operations', [
            'version' => '0',
            'values' => ['wp_response_kib' => '128', 'wp_readonly_response_kib' => '512', 'secret' => 'attack'],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('values');
        $this->put('/admin/operations', [
            'version' => '0',
            'values' => ['wp_response_kib' => '128', 'wp_readonly_response_kib' => '512'],
            'current_password' => 'incorrect',
        ])->assertSessionHasErrors('current_password');

        self::assertSame(0, DB::table('operational_setting_changes')->count());
        self::assertSame(0, (int) DB::table('operational_settings')->value('version'));

        $this->put('/admin/operations', [
            'version' => '0',
            'values' => ['wp_response_kib' => '128', 'wp_readonly_response_kib' => '512'],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        $this->put('/admin/operations', [
            'version' => '0',
            'values' => ['wp_response_kib' => '256', 'wp_readonly_response_kib' => '512'],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('version');
        self::assertSame(128 * 1024, (new OperationalSettings)->responseLimitBytes(false));
        self::assertSame(2, DB::table('operational_setting_changes')->count());
        self::assertSame(1, (int) DB::table('operational_settings')->value('version'));
    }

    public function test_stale_form_recovery_never_pairs_an_old_draft_with_the_current_revision(): void
    {
        $this->actingAs($this->account('owner'));
        $values = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        $values['wp_response_kib'] = '128';
        $values['ssh_command_operations_per_minute'] = '90';
        $this->from('/admin/operations')->put('/admin/operations', [
            'version' => '0', 'values' => $values, 'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect('/admin/operations');
        $stale = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        $stale['wp_response_kib'] = '256';
        $recovery = 'Your earlier draft was not applied. Current saved settings are shown. Review and re-enter your intended changes, then confirm and save.';
        foreach ([
            ['0', $stale, 'CorrectHorse!234', 'version'],
            ['0', $stale, 'wrong-password', 'current_password'],
            ['0', array_replace($stale, ['wp_response_kib' => '1']), 'CorrectHorse!234', 'values.wp_response_kib'],
            ['invalid', $stale, 'CorrectHorse!234', 'version'],
            [null, $stale, 'CorrectHorse!234', 'version'],
            [['invalid'], $stale, 'CorrectHorse!234', 'version'],
            ['-1', $stale, 'CorrectHorse!234', 'version'],
        ] as [$revision, $submitted, $password, $errorKey]) {
            $reply = $this->from('/admin/operations')->put('/admin/operations', [
                'version' => $revision, 'values' => $submitted, 'current_password' => $password,
            ])->assertAdminRedirect('/admin/operations')->assertSessionHasErrors($errorKey);
            $html = $this->get($reply->headers->get('Location'))->assertOk()->getContent();
            $dom = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
            $xpath = new \DOMXPath($dom);
            self::assertSame(1, substr_count($html, $recovery));
            self::assertStringNotContainsString('Reload the page before saving.', $html);
            self::assertSame(1, (int) $xpath->evaluate('count(//*[@data-admin-feedback][@tabindex="-1"][@autofocus])'));
            self::assertSame(1, (int) $xpath->evaluate('count(//main//*[@role="alert"])'));
            self::assertSame('1', $xpath->evaluate('string(//input[@name="version"]/@value)'));
            foreach ($values as $key => $value) {
                self::assertSame($value, $xpath->evaluate('string(//input[@id="setting_'.$key.'"]/@value)'), $key);
                self::assertSame(0, (int) $xpath->evaluate('count(//input[@id="setting_'.$key.'"][@aria-invalid="true"])'), $key);
            }
            self::assertSame('', $xpath->evaluate('string(//input[@name="current_password"]/@value)'));
            $feedback = $xpath->evaluate('normalize-space(//*[@id="admin-feedback"])');
            if ($revision === '0') {
                self::assertStringContainsString('Operational settings changed while you were editing.', $feedback);
            } else {
                self::assertStringContainsString('The submitted settings revision could not be verified.', $feedback);
                self::assertStringContainsString('version', $feedback);
            }
            if ($errorKey === 'current_password') {
                self::assertSame(1, substr_count($html, 'The current password is invalid.'));
                self::assertStringContainsString('current-password-error', $xpath->evaluate('string(//input[@name="current_password"]/@aria-describedby)'));
                self::assertSame(1, (int) $xpath->evaluate('count(//*[@id="current-password-error"])'));
            } elseif ($errorKey === 'values.wp_response_kib') {
                self::assertStringContainsString('wp response kib', $feedback);
            }
            self::assertSame(1, (int) DB::table('operational_settings')->value('version'));
            self::assertSame(2, DB::table('operational_setting_changes')->count());
            // Correlated result is one-shot, not persisted as a notice.
            $this->get($reply->headers->get('Location'))->assertOk()->assertDontSee($recovery);
        }
        $values['wp_response_kib'] = '256';
        $this->from('/admin/operations')->put('/admin/operations', [
            'version' => '1', 'values' => $values, 'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect('/admin/operations');
        self::assertSame(2, (int) DB::table('operational_settings')->value('version'));
        self::assertSame(3, DB::table('operational_setting_changes')->count());
        self::assertSame(90, (new OperationalSettings)->state()['overrides']['ssh_command_operations_per_minute']);
    }

    public function test_malformed_nested_numeric_input_renders_validation_recovery(): void
    {
        $this->actingAs($this->account('owner'));
        $values = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        $values['wp_response_kib'] = ['invalid'];
        $values['ssh_command_operations_per_minute'] = '90';
        $reply = $this->from('/admin/operations')->put('/admin/operations', [
            'version' => '0', 'values' => $values, 'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect('/admin/operations')->assertSessionHasErrors('values.wp_response_kib');
        $this->get($reply->headers->get('Location'))->assertOk()
            ->assertSee('setting_wp_response_kib_error')
            ->assertSee('value="90"', false)
            ->assertDontSee('Current saved settings are shown.');
        self::assertSame(0, (int) DB::table('operational_settings')->value('version'));
        self::assertSame(0, DB::table('operational_setting_changes')->count());
    }

    public function test_owner_can_tune_connection_and_total_request_deadlines_without_env_edit_and_legacy_form_preserves_them(): void
    {
        config()->set('bridge.http.connect_timeout_seconds', 2);
        config()->set('bridge.http.request_timeout_seconds', 5);
        $owner = $this->account('owner');
        $this->actingAs($owner)->get('/admin/operations')
            ->assertOk()
            ->assertSee('WordPress connection deadlines')
            ->assertSee('Total request deadline')
            ->assertSee('wp_connect_timeout_seconds')
            ->assertSee('wp_request_timeout_seconds');

        self::assertSame(['connect' => 2, 'request' => 5],
            (new OperationalSettings)->httpTimeoutsSeconds());

        $this->put('/admin/operations', [
            'version' => '0',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '6',
                'wp_request_timeout_seconds' => '18',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect(route('admin.operations.index'));

        self::assertSame(['connect' => 6, 'request' => 18],
            (new OperationalSettings)->httpTimeoutsSeconds());
        self::assertSame(1, (int) DB::table('operational_settings')->value('version'));
        self::assertEqualsCanonicalizing(
            ['wp_connect_timeout_seconds', 'wp_request_timeout_seconds'],
            DB::table('operational_setting_changes')->pluck('setting_key')->all(),
        );
        // Older app releases decode this JSON and reject unknown keys.
        // Timeout columns are deliberately separated for safe source rollback.
        $row = DB::table('operational_settings')->first();
        self::assertSame([], json_decode((string) $row->overrides, true));
        self::assertSame(6, (int) $row->wp_connect_timeout_seconds);
        self::assertSame(18, (int) $row->wp_request_timeout_seconds);
        // An older Owner tab still posts only the original two response keys.
        // Its save must not discard already persisted new timeout overrides.
        $this->put('/admin/operations', [
            'version' => '1',
            'values' => ['wp_response_kib' => '128', 'wp_readonly_response_kib' => ''],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(['connect' => 6, 'request' => 18],
            (new OperationalSettings)->httpTimeoutsSeconds());
        self::assertSame(128 * 1024, (new OperationalSettings)->responseLimitBytes(false));
        self::assertSame(2, (int) DB::table('operational_settings')->value('version'));

        $this->put('/admin/operations', [
            'version' => '2',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '',
                'wp_request_timeout_seconds' => '',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(['connect' => 2, 'request' => 5],
            (new OperationalSettings)->httpTimeoutsSeconds());
        self::assertSame([], (new OperationalSettings)->state()['overrides']);
        self::assertSame(3, (int) DB::table('operational_settings')->value('version'));
        self::assertSame(6, DB::table('operational_setting_changes')->count());
    }

    public function test_invalid_timeout_pairs_stale_version_and_unknown_fields_do_not_mutate_or_audit(): void
    {
        $owner = $this->account('owner');
        $this->actingAs($owner);

        foreach ([
            ['wp_connect_timeout_seconds' => '15', 'wp_request_timeout_seconds' => '14'],
            ['wp_connect_timeout_seconds' => '16', 'wp_request_timeout_seconds' => '30'],
            ['wp_connect_timeout_seconds' => '1', 'wp_request_timeout_seconds' => '31'],
        ] as $invalid) {
            $this->put('/admin/operations', [
                'version' => '0',
                'values' => [
                    'wp_response_kib' => '',
                    'wp_readonly_response_kib' => '',
                    ...$invalid,
                ],
                'current_password' => 'CorrectHorse!234',
            ])->assertSessionHasErrors();
        }
        $this->put('/admin/operations', [
            'version' => '0',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '15',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('values.wp_request_timeout_seconds');
        $this->put('/admin/operations', [
            'version' => '0',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '4',
                'wp_request_timeout_seconds' => '12',
                'hidden_switch' => 'anything',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('values');

        self::assertSame(0, (int) DB::table('operational_settings')->value('version'));
        self::assertSame(0, DB::table('operational_setting_changes')->count());
        $this->put('/admin/operations', [
            'version' => '0',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '4',
                'wp_request_timeout_seconds' => '12',
            ],
            'current_password' => 'incorrect',
        ])->assertSessionHasErrors('current_password');
        self::assertSame(0, DB::table('operational_setting_changes')->count());
    }

    public function test_legacy_env_timeout_normalization_does_not_block_unrelated_owner_response_budget_edits(): void
    {
        // The pre-existing safe HTTP transport accepted this source pair by
        // using max(connect, request) as its total deadline. A response-only
        // Owner change must not newly brick the form on such installations.
        config()->set('bridge.http.connect_timeout_seconds', 12);
        config()->set('bridge.http.request_timeout_seconds', 5);
        self::assertSame(['connect' => 12, 'request' => 12],
            (new OperationalSettings)->httpTimeoutsSeconds());

        $owner = $this->account('owner');
        $this->actingAs($owner)->put('/admin/operations', [
            'version' => '0',
            'values' => [
                'wp_response_kib' => '128',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '',
                'wp_request_timeout_seconds' => '',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect(route('admin.operations.index'));
        self::assertSame(128 * 1024, (new OperationalSettings)->responseLimitBytes(false));
        self::assertSame(['connect' => 12, 'request' => 12],
            (new OperationalSettings)->httpTimeoutsSeconds());
        self::assertSame(1, DB::table('operational_settings')->value('version'));

        // Explicitly unsafe new pairs are still blocked; no audit change.
        $this->put('/admin/operations', [
            'version' => '1',
            'values' => [
                'wp_response_kib' => '128',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '10',
                'wp_request_timeout_seconds' => '5',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('values.wp_request_timeout_seconds');
        self::assertSame(1, DB::table('operational_settings')->value('version'));
        self::assertSame(1, DB::table('operational_setting_changes')->count());
    }

    public function test_persisted_two_second_total_deadline_includes_dns_and_new_request_sees_reset(): void
    {
        config()->set('bridge.http.connect_timeout_seconds', 2);
        config()->set('bridge.http.request_timeout_seconds', 5);
        $owner = $this->account('owner');
        $this->actingAs($owner)->put('/admin/operations', [
            'version' => '0',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '1',
                'wp_request_timeout_seconds' => '2',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();

        $resolver = new class implements DnsResolver
        {
            public int $queries = 0;

            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                $this->queries++;
                usleep(2_200_000);

                return ['1.1.1.1'];
            }
        };
        $this->app->instance(DnsResolver::class, $resolver);
        Http::fake(fn (Request $request) => Http::response('ready', 200));
        try {
            app(SafeHttpClient::class)->get('https://wp.example.test/metadata');
            self::fail('A two-second total network deadline must include the DNS time.');
        } catch (OutboundRequestException $exception) {
            self::assertSame('network_failure', $exception->reason);
        }
        Http::assertNothingSent();
        self::assertSame(1, $resolver->queries);
        self::assertSame(['connect' => 1, 'request' => 2],
            (new OperationalSettings)->httpTimeoutsSeconds());

        $this->put('/admin/operations', [
            'version' => '1',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '',
                'wp_request_timeout_seconds' => '',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame('ready', app(SafeHttpClient::class)
            ->get('https://wp.example.test/metadata')->body);
        Http::assertSentCount(1);
        self::assertSame(2, $resolver->queries);
    }

    public function test_owner_can_tune_ssh_file_transfer_budgets_without_creating_a_second_settings_service(): void
    {
        config()->set('ssh.file_transfer.max_bytes', 8388608);
        config()->set('ssh.file_transfer.max_seconds', 30);
        $owner = $this->account('owner');
        $this->actingAs($owner);
        $settings = app(OperationalSettings::class);
        self::assertSame(['max_bytes' => 8388608, 'max_seconds' => 30], $settings->sshTransferLimits());

        $this->get('/admin/operations')->assertOk()
            ->assertSee('SSH whole-file transfer')
            ->assertSee('ssh_transfer_max_kib')
            ->assertSee('ssh_transfer_max_seconds');

        $this->put('/admin/operations', [
            'version' => '0',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '',
                'wp_request_timeout_seconds' => '',
                'ssh_transfer_max_kib' => '2048',
                'ssh_transfer_max_seconds' => '20',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(['max_bytes' => 2097152, 'max_seconds' => 20],
            (new OperationalSettings)->sshTransferLimits());
        $row = DB::table('operational_settings')->first();
        self::assertSame(2048, (int) $row->ssh_transfer_max_kib);
        self::assertSame(20, (int) $row->ssh_transfer_max_seconds);
        self::assertSame([], json_decode((string) $row->overrides, true));
        self::assertEqualsCanonicalizing(
            ['ssh_transfer_max_kib', 'ssh_transfer_max_seconds'],
            DB::table('operational_setting_changes')->pluck('setting_key')->all(),
        );

        // Previous four-key admin tab must preserve the newer SSH limits.
        $this->put('/admin/operations', [
            'version' => '1',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '',
                'wp_request_timeout_seconds' => '',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(['max_bytes' => 2097152, 'max_seconds' => 20],
            (new OperationalSettings)->sshTransferLimits());

        // Invalid maximum or deadline never alters a persisted configuration.
        $this->put('/admin/operations', [
            'version' => '1',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '',
                'wp_request_timeout_seconds' => '',
                'ssh_transfer_max_kib' => '4294967296',
                'ssh_transfer_max_seconds' => '0',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors(['values.ssh_transfer_max_kib', 'values.ssh_transfer_max_seconds']);
        self::assertSame(1, (int) DB::table('operational_settings')->value('version'));

        $this->put('/admin/operations', [
            'version' => '1',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '',
                'wp_request_timeout_seconds' => '',
                'ssh_transfer_max_kib' => '',
                'ssh_transfer_max_seconds' => '',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(['max_bytes' => 8388608, 'max_seconds' => 30],
            (new OperationalSettings)->sshTransferLimits());
        self::assertSame(2, (int) DB::table('operational_settings')->value('version'));
    }

    public function test_owner_can_select_extended_synchronous_deadlines_without_changing_defaults_or_old_form_semantics(): void
    {
        $this->actingAs($this->account('owner'));
        $settings = new OperationalSettings;
        self::assertSame(30, $settings->sshTransferLimits()['max_seconds']);
        self::assertSame(15, $settings->sshCommandLimits()['max_seconds']);

        $values = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        $values['ssh_transfer_max_seconds'] = '3600';
        $values['ssh_command_timeout_seconds'] = '600';
        $this->put('/admin/operations', [
            'version' => '0', 'values' => $values,
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(3600, (new OperationalSettings)->sshTransferLimits()['max_seconds']);
        self::assertSame(600, (new OperationalSettings)->sshCommandLimits()['max_seconds']);
        self::assertSame(3600, (int) DB::table('operational_settings')->value('ssh_transfer_max_seconds'));
        self::assertSame(600, (int) DB::table('operational_settings')->value('ssh_command_timeout_seconds'));

        // Stale four-key forms preserve both newer deadline overrides.
        $this->put('/admin/operations', [
            'version' => '1',
            'values' => array_slice($values, 0, 4, true),
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(3600, (new OperationalSettings)->sshTransferLimits()['max_seconds']);
        self::assertSame(600, (new OperationalSettings)->sshCommandLimits()['max_seconds']);

        $values['ssh_transfer_max_seconds'] = '3601';
        $values['ssh_command_timeout_seconds'] = '601';
        $this->put('/admin/operations', [
            'version' => '1', 'values' => $values,
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors(['values.ssh_transfer_max_seconds', 'values.ssh_command_timeout_seconds']);
        self::assertSame(1, (int) DB::table('operational_settings')->value('version'));
    }

    public function test_ssh_transfer_source_fallback_is_capped_independently_from_owner_overrides(): void
    {
        config()->set('ssh.file_transfer.max_seconds', 7200);
        self::assertSame(3600, (new OperationalSettings)->sshTransferLimits()['max_seconds']);
        $this->actingAs($this->account('owner'))
            ->get('/admin/operations')->assertOk()
            ->assertSee('3600');
    }

    public function test_v3_schema_rollback_refuses_to_erase_extended_synchronous_deadlines(): void
    {
        $migration = require base_path('database/migrations/0001_01_01_000001_create_gateway_v3_schema.php');
        DB::table('operational_settings')->where('id', 1)->update([
            'ssh_transfer_max_seconds' => 3600, 'ssh_command_timeout_seconds' => 600,
        ]);
        try {
            $migration->down();
            self::fail('A rollback must not truncate or invalidate an active Owner deadline.');
        } catch (\RuntimeException $exception) {
            self::assertStringContainsString('Do not roll back the Gateway v3 baseline', $exception->getMessage());
        }
        self::assertSame(3600, (int) DB::table('operational_settings')->value('ssh_transfer_max_seconds'));
        self::assertSame(600, (int) DB::table('operational_settings')->value('ssh_command_timeout_seconds'));
    }

    public function test_ssh_command_budgets_preserve_defaults_and_previous_admin_forms(): void
    {
        $owner = $this->account('owner');
        $this->actingAs($owner);
        self::assertSame(['max_bytes' => 8192, 'max_seconds' => 15],
            (new OperationalSettings)->sshCommandLimits());
        $this->get('/admin/operations')->assertOk()
            ->assertSee('SSH commands')
            ->assertSee('ssh_command_timeout_seconds')
            ->assertSee('ssh_command_max_kib');

        $this->put('/admin/operations', [
            'version' => '0',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '',
                'wp_request_timeout_seconds' => '',
                'ssh_transfer_max_kib' => '',
                'ssh_transfer_max_seconds' => '',
                'ssh_command_timeout_seconds' => '30',
                'ssh_command_max_kib' => '64',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(['max_bytes' => 65536, 'max_seconds' => 30],
            (new OperationalSettings)->sshCommandLimits());
        self::assertSame([], json_decode((string) DB::table('operational_settings')->value('overrides'), true));
        self::assertEqualsCanonicalizing(
            ['ssh_command_timeout_seconds', 'ssh_command_max_kib'],
            DB::table('operational_setting_changes')->pluck('setting_key')->all(),
        );

        // A previous six-key UI must not erase new command limits.
        $this->put('/admin/operations', [
            'version' => '1',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '',
                'wp_request_timeout_seconds' => '',
                'ssh_transfer_max_kib' => '',
                'ssh_transfer_max_seconds' => '',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(['max_bytes' => 65536, 'max_seconds' => 30],
            (new OperationalSettings)->sshCommandLimits());

        $invalid = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        $invalid['ssh_command_timeout_seconds'] = '601';
        $invalid['ssh_command_max_kib'] = '513';
        $this->put('/admin/operations', [
            'version' => '1',
            'values' => $invalid,
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors(['values.ssh_command_timeout_seconds', 'values.ssh_command_max_kib']);

        $this->put('/admin/operations', [
            'version' => '1',
            'values' => [
                'wp_response_kib' => '',
                'wp_readonly_response_kib' => '',
                'wp_connect_timeout_seconds' => '',
                'wp_request_timeout_seconds' => '',
                'ssh_transfer_max_kib' => '',
                'ssh_transfer_max_seconds' => '',
                'ssh_command_timeout_seconds' => '',
                'ssh_command_max_kib' => '',
            ],
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(['max_bytes' => 8192, 'max_seconds' => 15],
            (new OperationalSettings)->sshCommandLimits());
        self::assertSame(2, (int) DB::table('operational_settings')->value('version'));
    }

    public function test_owner_controls_detached_job_budget_and_older_form_preserves_new_settings(): void
    {
        $this->actingAs($this->account('owner'));
        $defaults = [
            'max_active_per_user' => 2, 'max_runtime_seconds' => 300,
            'retention_hours' => 24, 'preparing_grace_seconds' => 120,
            'reconcile_grace_seconds' => 600, 'max_script_bytes' => 16384,
        ];
        self::assertSame($defaults, (new OperationalSettings)->sshJobLimits());

        $blank = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        $blank['ssh_job_max_active_per_user'] = '25';
        $blank['ssh_job_max_runtime_seconds'] = '86400';
        $blank['ssh_job_retention_hours'] = '168';
        $blank['ssh_job_preparing_grace_seconds'] = '240';
        $blank['ssh_job_reconcile_grace_seconds'] = '1800';
        $blank['ssh_job_max_script_kib'] = '64';
        $this->put('/admin/operations', [
            'version' => '0', 'values' => $blank,
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        $changed = [
            'max_active_per_user' => 25, 'max_runtime_seconds' => 86400,
            'retention_hours' => 168, 'preparing_grace_seconds' => 240,
            'reconcile_grace_seconds' => 1800, 'max_script_bytes' => 65536,
        ];
        self::assertSame($changed, (new OperationalSettings)->sshJobLimits());
        self::assertSame(6, DB::table('operational_setting_changes')->count());

        // An older tab with only eight pre-Job fields must not erase overrides.
        $this->put('/admin/operations', [
            'version' => '1',
            'values' => array_fill_keys(array_slice(array_keys(OperationalSettings::allowed()), 0, 8), ''),
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame($changed, (new OperationalSettings)->sshJobLimits());
        self::assertSame(1, (int) DB::table('operational_settings')->value('version'));

        // A browser tab opened before the new script-size control was added
        // must retain the new override instead of resetting it silently.
        $preScriptForm = array_intersect_key($blank, array_flip(array_slice(array_keys(OperationalSettings::allowed()), 0, 13)));
        $this->put('/admin/operations', [
            'version' => '1', 'values' => $preScriptForm,
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame($changed, (new OperationalSettings)->sshJobLimits());
        self::assertSame(1, (int) DB::table('operational_settings')->value('version'));

        $wrong = $blank;
        $wrong['ssh_job_max_active_per_user'] = '1025';
        $wrong['ssh_job_max_runtime_seconds'] = '604801';
        $wrong['ssh_job_preparing_grace_seconds'] = '29';
        $wrong['ssh_job_max_script_kib'] = '513';
        $this->put('/admin/operations', [
            'version' => '1', 'values' => $wrong,
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors([
            'values.ssh_job_max_active_per_user',
            'values.ssh_job_max_runtime_seconds',
            'values.ssh_job_preparing_grace_seconds',
            'values.ssh_job_max_script_kib',
        ]);
        self::assertSame($changed, (new OperationalSettings)->sshJobLimits());

        $this->put('/admin/operations', [
            'version' => '1',
            'values' => array_fill_keys(array_keys(OperationalSettings::allowed()), ''),
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame($defaults, (new OperationalSettings)->sshJobLimits());
    }

    public function test_owner_accepts_independent_exact_512_kib_limits_and_preserves_old_forms(): void
    {
        $this->actingAs($this->account('owner'));
        $defaults = new OperationalSettings;
        self::assertSame(['stdout_bytes' => 16384, 'stderr_bytes' => 8192],
            $defaults->sshCommandOutputLimits());
        self::assertSame(16384, $defaults->sshJobOutputWindowBytes());
        self::assertSame(['read_bytes' => 16384, 'write_bytes' => 16384, 'list_name_bytes' => 16384],
            $defaults->sshFileLimits());

        $values = array_fill_keys(array_keys(OperationalSettings::allowed()), '');
        foreach ([
            'ssh_command_timeout_seconds' => '360',
            'ssh_command_max_kib' => '512',
            'ssh_job_max_script_kib' => '512',
            'ssh_command_stdout_kib' => '512',
            'ssh_command_stderr_kib' => '512',
            'ssh_job_output_window_kib' => '512',
            'ssh_file_read_window_kib' => '512',
            'ssh_file_write_window_kib' => '512',
            'ssh_file_list_name_kib' => '512',
        ] as $key => $value) {
            $values[$key] = $value;
        }
        $this->put('/admin/operations', [
            'version' => '0', 'values' => $values,
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();

        $limits = new OperationalSettings;
        self::assertSame(['max_bytes' => 524288, 'max_seconds' => 360], $limits->sshCommandLimits());
        self::assertSame(['stdout_bytes' => 524288, 'stderr_bytes' => 524288],
            $limits->sshCommandOutputLimits());
        self::assertSame(524288, $limits->sshJobLimits()['max_script_bytes']);
        self::assertSame(524288, $limits->sshJobOutputWindowBytes());
        self::assertSame(['read_bytes' => 524288, 'write_bytes' => 524288, 'list_name_bytes' => 524288],
            $limits->sshFileLimits());
        self::assertSame(9, DB::table('operational_setting_changes')->count());

        // Previously opened 14-key tabs must not erase the six new controls.
        $legacy = array_intersect_key($values, array_flip(
            array_slice(array_keys(OperationalSettings::allowed()), 0, 14),
        ));
        $this->put('/admin/operations', [
            'version' => '1', 'values' => $legacy,
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(524288, (new OperationalSettings)->sshFileLimits()['read_bytes']);
        self::assertSame(1, (int) DB::table('operational_settings')->value('version'));

        $this->put('/admin/operations', [
            'version' => '0', 'values' => array_fill_keys(array_keys(OperationalSettings::allowed()), ''),
            'current_password' => 'CorrectHorse!234',
        ])->assertSessionHasErrors('version');
        self::assertSame(524288, (new OperationalSettings)->sshCommandOutputLimits()['stderr_bytes']);

        $this->put('/admin/operations', [
            'version' => '1', 'values' => array_fill_keys(array_keys(OperationalSettings::allowed()), ''),
            'current_password' => 'CorrectHorse!234',
        ])->assertAdminRedirect();
        self::assertSame(['max_bytes' => 8192, 'max_seconds' => 15],
            (new OperationalSettings)->sshCommandLimits());
        self::assertSame(['stdout_bytes' => 16384, 'stderr_bytes' => 8192],
            (new OperationalSettings)->sshCommandOutputLimits());
        self::assertSame(2, (int) DB::table('operational_settings')->value('version'));
    }

    public function test_v3_schema_rollback_refuses_lossy_setting_rollback(): void
    {
        $migration = require base_path('database/migrations/0001_01_01_000001_create_gateway_v3_schema.php');
        DB::table('operational_settings')->where('id', 1)->update(['ssh_command_timeout_seconds' => 360]);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Do not roll back the Gateway v3 baseline');
        $migration->down();
    }

    public function test_v3_schema_rollback_refuses_dropping_configured_fields(): void
    {
        $migration = require base_path('database/migrations/0001_01_01_000001_create_gateway_v3_schema.php');
        DB::table('operational_settings')->where('id', 1)->update(['ssh_command_stdout_kib' => 512]);
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage('Do not roll back the Gateway v3 baseline');
        $migration->down();
    }

    private function account(string $role): User
    {
        return User::query()->create([
            'name' => 'Settings '.$role,
            'email' => $role.'-settings@example.test',
            'password' => 'CorrectHorse!234',
            'role' => $role,
            'target_scope_mode' => 'all',
            'access_enabled' => true,
        ]);
    }
}
