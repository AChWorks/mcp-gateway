<?php

namespace Tests\Feature\Admin;

use App\Application\Admin\TargetDashboardOverview;
use App\Application\Targets\TargetCheckEvidence;
use App\Domain\Access\GatewayPermission;
use App\Domain\Access\GatewayRole;
use App\Domain\Access\TargetScopeMode;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetCredential;
use App\Domain\Targets\TargetGroup;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetConfig;
use App\Infrastructure\Connectors\ArvanCloud\ArvanApiTargetVault;
use App\Infrastructure\Connectors\GenericRest\GenericRestTargetAdapter;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\Relay\ConnectionRelayOnboarding;
use App\Infrastructure\Http\DnsResolver;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\MessageBag;
use Illuminate\Support\ViewErrorBag;
use Tests\TestCase;

final class AdminUiPresentationTest extends TestCase
{
    use RefreshDatabase;

    public function test_permanent_updater_reuses_admin_styles_and_explicit_owner_action(): void
    {
        $source = (string) file_get_contents(public_path('update.php'));
        self::assertStringContainsString('href="/css/admin.css"', $source);
        self::assertStringContainsString('class="updater-topbar"', $source);
        self::assertStringContainsString('class="updater-stack"', $source);
        self::assertStringContainsString("updaterPanel('Release notes'", $source);
        self::assertStringContainsString('data-version="installed"', $source);
        self::assertStringContainsString('data-version="destination"', $source);
        self::assertStringContainsString('prefers-color-scheme: dark', $source);
        self::assertStringContainsString('prefers-reduced-motion: reduce', $source);
        self::assertStringContainsString('name="action" value="online-start"', $source);
        self::assertStringContainsString('method="post" action="/update/"', $source);
        self::assertStringContainsString('name="_token"', $source);
    }

    public function test_activity_error_disclosure_uses_the_recorded_oauth_reason_for_actionable_guidance(): void
    {
        $reference = 'f21c6524-6ac7-4de5-b3b6-a3d135f2b6e5';
        app(ActivityRecorder::class)->record($reference, 'oauth-token-refresh', 'failure', null, 'invalid_client', [
            'oauth_failure_stage' => 'jwks_resolution',
            'oauth_failure_reason' => 'assertion_key_id_unavailable',
            'client_assertion' => 'NEVER_INCLUDE_RAW_ASSERTION',
        ]);

        $this->actingAs($this->owner())
            ->get('/admin/activity?diagnostic_reference='.$reference)
            ->assertOk()
            ->assertSee('Explain error')
            ->assertSee('assertion_key_id_unavailable')
            ->assertSee('JWKS')
            ->assertDontSee('NEVER_INCLUDE_RAW_ASSERTION');
    }

    public function test_latest_observation_and_unresolved_check_failure_are_independent(): void
    {
        $this->actingAs($this->owner());
        $target = Target::query()->create(['target_id' => 'two-checks', 'display_name' => 'Independent checks', 'connector_type' => 'arvancloud'])->refresh();
        ArvanApiTargetConfig::query()->create(['target_record_id' => $target->id, 'base_url' => 'https://api.example.test/cdn/4.0', 'probe_path' => '/domains']);
        foreach ([['10:00', '11:00'], ['11:00', '10:00']] as [$head,$get]) {
            foreach ([[TargetCheckEvidence::ARVAN_HTTPS, $head, null], [TargetCheckEvidence::ARVAN_AUTH, $get, 'fixture_failure']] as [$kind,$time,$error]) {
                DB::table('target_check_evidence')->updateOrInsert(['target_record_id' => $target->id, 'kind' => $kind], [
                    'transport_revision' => $target->transport_revision, 'observed_at' => '2027-01-02 '.$time.':00', 'error_code' => $error,
                ]);
            }
            $this->get('/admin/targets?check=failed')->assertOk()->assertSee('Independent checks')->assertSee('Check failed')->assertSee('2027-01-02 11:00 UTC');
            $this->get('/admin/targets/two-checks')->assertOk()->assertSee('Check failed')->assertSee('2027-01-02 11:00:00 UTC')->assertSee('fixture_failure');
        }
    }

    public function test_relay_management_uses_native_accessible_forms_without_privileged_host_controls(): void
    {
        $relay = ConnectionRelay::query()->create([
            'relay_id' => 'ui-test-relay', 'display_name' => 'Secondary Relay',
            'control_host' => '198.51.100.42', 'control_port' => 22,
            'control_user' => 'relay-user',
            'control_host_key' => 'ssh-ed25519 synthetic-display-only',
            'local_socks_port' => 46901,
        ]);
        app(ConnectionRelayOnboarding::class)->prepare($relay);
        $relay->refresh();
        $this->actingAs($this->owner());
        $this->get('/admin/settings/connection-relays')->assertOk()
            ->assertSee('Manage Secondary Relay')->assertSee('All protocols')->assertDontSee('gateway:relay-install')
            ->assertDontSee('relay-toggle-password-')->assertDontSee('Rename Relay');
        $html = $this->get('/admin/settings/connection-relays?manage='.$relay->id)
            ->assertOk()
            ->assertSee('Two-command Relay setup')
            ->assertSee('gateway:relay-install')
            ->assertSee('Delete Relay')
            ->assertDontSee('nftables')
            ->assertDontSee('issue-readiness')
            ->getContent();

        $dom = new \DOMDocument;
        $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $xpath = new \DOMXPath($dom);
        self::assertSame(1, (int) $xpath->evaluate('count(//select[@name="relay_type"]/option[@value="auto"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//textarea[@name="relay_configuration" and @autocomplete="off"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//label[@for="relay-configuration"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//label[@for="relay-add-via"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//select[@id="relay-add-via" and @name="via_relay_id"]/option[@value="" and @selected])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//textarea[@id="relay-configuration" and @dir="ltr" and @aria-describedby="relay-format"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//article[@aria-labelledby="relay-title-'.$relay->getKey().'"]//h3[@id="relay-title-'.$relay->getKey().'"])'));
        $url = '/settings/connection-relays/'.$relay->getKey();

        self::assertSame(1, (int) $xpath->evaluate('count(//a[@href="#relay-add-heading"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//main//dialog[@data-relay-drawer]//article[contains(@class,"target-subsection")])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//form[contains(@action,"'.$url.'/name")]/input[@name="_method"][@value="PUT"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//form[contains(@action,"'.$url.'")]/input[@name="_method"][@value="DELETE"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//label[@for="relay-connect-'.$relay->getKey().'"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//textarea[@id="relay-connect-'.$relay->getKey().'"][@readonly])'));
        self::assertSame(2, (int) $xpath->evaluate('count(//div[contains(@class,"field-control-actions")]/textarea[@readonly])'));
        self::assertSame(2, (int) $xpath->evaluate('count(//div[contains(@class,"field-control-actions")]/div[contains(@class,"action-row")]/button[@data-copy-command])'));
        self::assertSame(0, (int) $xpath->evaluate('count(//input[@name="confirm_gateway_cleanup"])'));

        DB::table('connection_relays')->where('id', $relay->getKey())->update(['enabled' => true]);
        $this->get('/admin/settings/connection-relays?manage='.$relay->id)->assertOk()
            ->assertDontSee('Type Relay ID to confirm')
            ->assertSee('Rename Relay');
    }

    public function test_collapsible_target_sections_and_shared_diagnostic_rows_are_semantic(): void
    {
        $targetSource = file_get_contents(resource_path('views/admin/targets/show.blade.php'));
        $sshSource = file_get_contents(resource_path('views/admin/targets/connectors/ssh/detail-actions.blade.php'));
        $reverseSource = file_get_contents(resource_path('views/admin/reverse-ssh/index.blade.php'));
        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($targetSource);
        self::assertIsString($sshSource);
        self::assertIsString($reverseSource);
        self::assertIsString($css);
        self::assertStringContainsString('<details class="panel panel-danger admin-collapsible-panel"', $targetSource);
        self::assertStringContainsString('Target details and diagnostic history', $targetSource);
        self::assertStringNotContainsString('Registered SSH/connector details and diagnostic history', $targetSource);
        self::assertStringContainsString('<summary><h2 id="target-remove-title" class="admin-disclosure-heading">', $targetSource);
        self::assertStringContainsString('<summary><h3 class="admin-disclosure-heading">', $sshSource);
        self::assertStringContainsString('Reissue Managed Reverse route (advanced)', $sshSource);
        self::assertStringContainsString('Revoke managed Reverse SSH (destructive)', $sshSource);
        self::assertStringContainsString("old('managed_reverse_action') === 'reissue'", $sshSource);
        self::assertStringContainsString("old('managed_reverse_action') === 'revoke'", $sshSource);
        self::assertStringContainsString('data-admin-manual-entry data-admin-server-value=""', $sshSource);
        self::assertStringContainsString('.detail-list {', $css);
        self::assertStringContainsString('.field-control-actions > .action-row {', $css);
        self::assertStringContainsString('.target-help-details code.command-snippet {', $css);
        self::assertStringNotContainsString('.target-help-details code {', $css);
        self::assertStringContainsString('.admin-collapsible-panel > summary', $css);
        self::assertSame(0, substr_count($reverseSource, "<dt>{{ __('Host readiness') }}</dt>"));
    }

    public function test_shared_admin_action_help_and_native_disclosure_spacing_covers_all_target_connectors(): void
    {
        $css = (string) file_get_contents(public_path('css/admin.css'));

        // Panel/context and action/help relationships use inherited semantic tokens,
        // rather than a per-Target, per-connector or inline spacing exception.
        self::assertMatchesRegularExpression(
            '/\.panel > :not\(h2, \.section-heading, summary\) \+ :is\(\.target-help-details, \.target-subsection, \.alert\)[^{]*\{[^}]*margin-block-start: var\(--ui-context-gap\);/s',
            $css,
        );
        self::assertMatchesRegularExpression(
            '/\.panel > \.field-help \+ :is\(\.field-help, \.filter-actions, form:not\(\.form-stack\)\)[^{]*\{[^}]*margin-block-start: var\(--ui-field-action-gap\);/s',
            $css,
        );
        self::assertMatchesRegularExpression(
            '/\.target-help-details\[open\],\s*\.operations-guidance\[open\]\s*\{\s*display: block;/s',
            $css,
        );
        self::assertMatchesRegularExpression(
            '/\.target-help-details\[open\] > :not\(summary\),\s*\.operations-guidance\[open\] > :not\(summary\)\s*\{\s*margin-block-start: var\(--ui-context-gap\);/s',
            $css,
        );
        self::assertStringContainsString(':where(details.panel)[open] > :not(summary)', $css);
        self::assertStringNotContainsString('details.panel[open] > :not(summary)', str_replace(':where(details.panel)[open]', '', $css));
        self::assertStringContainsString('.admin-collapsible-panel[open] > :not(summary)', $css);
        self::assertStringNotContainsString('.target-help-details[open] > .form-stack,', $css);
        self::assertStringContainsString('.panel > .field-help + :is(.field-help, .filter-actions, form:not(.form-stack))', $css);

        $owner = $this->owner();
        $arvan = Target::query()->create([
            'target_id' => 'qa-arvan-layout',
            'display_name' => 'Arvan layout test',
            'connector_type' => 'arvancloud',
            'ai_guidance' => 'Confirm with an Owner before making changes.',
        ]);
        $config = ArvanApiTargetConfig::query()->create([
            'target_record_id' => $arvan->getKey(),
            'base_url' => 'https://api.example.test/cdn/4.0',
            'probe_path' => '/domains',
            'spec_url' => null,
        ]);
        $vault = app(ArvanApiTargetVault::class);
        TargetCredential::query()->create([
            'target_record_id' => $arvan->getKey(),
            'connector_type' => 'arvancloud',
            'purpose' => ArvanApiTargetVault::PURPOSE,
            'encrypted_payload' => $vault->seal($arvan, $config, 'synthetic-layout-key-not-live'),
        ]);

        $this->actingAs($owner);
        foreach ([$arvan, Target::query()->create([
            'target_id' => 'qa-ssh-layout',
            'display_name' => 'SSH layout test',
            'connector_type' => 'ssh_direct',
            'ai_guidance' => 'Keep the remote identity and credentials separate.',
        ])] as $target) {
            $html = $this->get(route('admin.targets.show', ['target' => $target->target_id]))
                ->assertOk()->getContent();
            $document = new \DOMDocument;
            $document->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
            $xpath = new \DOMXPath($document);

            $operations = '//section[@aria-labelledby="target-operations-title"]';
            self::assertSame(1, (int) $xpath->evaluate('count('.$operations.'/form/following-sibling::p[contains(concat(" ",normalize-space(@class)," ")," field-help ")][1])'));
            self::assertSame(1, (int) $xpath->evaluate('count('.$operations.'/p[contains(concat(" ",normalize-space(@class)," ")," field-help ")]/following-sibling::div[contains(concat(" ",normalize-space(@class)," ")," target-subsection ")][1])'));
        }

        $html = $this->get('/admin/targets/qa-arvan-layout')->assertOk()
            ->assertSee('Verify API key (read-only GET)')
            ->assertSee('Check HTTPS endpoint (no API key)')
            ->assertSee('Remove stored API key (advanced)')
            ->getContent();
        $document = new \DOMDocument;
        $document->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $xpath = new \DOMXPath($document);

        $identity = '//section[@aria-labelledby="target-info-title"]';
        self::assertSame(1, (int) $xpath->evaluate('count('.$identity.'/details[1]/following-sibling::p[contains(concat(" ",normalize-space(@class)," ")," field-help ")][1])'));
        $checks = $identity.'/div[contains(concat(" ",normalize-space(@class)," ")," target-subsection ")][@aria-labelledby="arvan-connection-check-title"]';
        self::assertSame(1, (int) $xpath->evaluate('count('.$checks.'/div[contains(concat(" ",normalize-space(@class)," ")," filter-actions ")]/form[input[@name="arvan_check"][@value="endpoint"]])'));
        self::assertSame(1, (int) $xpath->evaluate('count('.$checks.'/div[contains(concat(" ",normalize-space(@class)," ")," filter-actions ")]/form[input[@name="arvan_check"][@value="authenticated"]])'));
        self::assertSame('arvan-verified-check-help', $xpath->evaluate('string('.$checks.'/div[contains(concat(" ",normalize-space(@class)," ")," filter-actions ")]/form[input[@name="arvan_check"][@value="authenticated"]]/@aria-describedby)'));
        self::assertSame(1, (int) $xpath->evaluate('count('.$checks.'/p[@id="arvan-verified-check-help"])'),
            'Authenticated GET form must reference help present in the normal state.');
        self::assertSame(1, (int) $xpath->evaluate('count('.$checks.'/following-sibling::details[contains(concat(" ",normalize-space(@class)," ")," target-help-details ")][1])'));
        self::assertSame(1, (int) $xpath->evaluate('count('.$identity.'/details[summary[contains(.,"Remove stored API key")]]/p[contains(concat(" ",normalize-space(@class)," ")," field-help ")]/following-sibling::form[1])'));

        $arvan->forceFill(['operations_paused' => true])->save();
        $pausedHtml = $this->get('/admin/targets/qa-arvan-layout')->assertOk()
            ->assertSee('Resume Target operations above')->getContent();
        $document = new \DOMDocument;
        $document->loadHTML($pausedHtml, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $pausedXPath = new \DOMXPath($document);
        self::assertSame(2, (int) $pausedXPath->evaluate('count('.$checks.'/div[contains(concat(" ",normalize-space(@class)," ")," filter-actions ")]/form/button[@disabled])'),
            'A paused Target must show both checks as disabled, with no actionable test dispatch.');
        self::assertSame(1, (int) $pausedXPath->evaluate('count('.$checks.'/p[@role="status"][contains(.,"Both actions are disabled while paused.")])'));
        self::assertSame('arvan-paused-check-help', $pausedXPath->evaluate('string('.$checks.'/div[contains(concat(" ",normalize-space(@class)," ")," filter-actions ")]/form[input[@name="arvan_check"][@value="authenticated"]]/@aria-describedby)'));
        self::assertSame(1, (int) $pausedXPath->evaluate('count('.$checks.'/p[@id="arvan-paused-check-help"])'),
            'The disabled authenticated form must refer to a rendered, visible paused-state explanation.');
    }

    public function test_all_admin_owner_reauthentication_fields_share_the_explicit_intent_guard(): void
    {
        $covered = 0;
        $directory = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator(resource_path('views/admin')),
        );
        foreach ($directory as $file) {
            if (! $file->isFile() || ! str_ends_with($file->getFilename(), '.blade.php')) {
                continue;
            }
            $contents = (string) file_get_contents($file->getPathname());
            // Blade interpolation can contain PHP object arrows, which are
            // not HTML tag boundaries. Mask those before scanning inputs.
            $source = preg_replace('/\{\{.*?\}\}/s', 'BLADE', $contents);
            preg_match_all('/<input\b[^>]*\bname="current_password"[^>]*>/s', $source, $matches);
            foreach ($matches[0] as $input) {
                $covered++;
                self::assertStringContainsString('data-admin-requires-intent', $input,
                    'Missing shared Owner password protection in '.$file->getPathname());
            }
        }
        self::assertGreaterThanOrEqual(25, $covered,
            'The Admin Owner field inventory unexpectedly shrank; inspect the actual forms.');
    }

    public function test_managed_reverse_owner_settings_and_recovery_use_accessible_shared_admin_forms(): void
    {
        $owner = $this->owner();
        $html = $this->actingAs($owner)
            ->get('/admin/settings/reverse-ssh')->assertOk()
            ->assertSee('Gateway host readiness')
            ->assertSee('Remote Target reachability')
            ->getContent();
        $dom = new \DOMDocument;
        $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $xpath = new \DOMXPath($dom);
        self::assertSame(1, (int) $xpath->evaluate(
            'count(//main/section[contains(@class,"panel")][@aria-labelledby="reverse-status"])',
        ));
        self::assertSame(1, (int) $xpath->evaluate(
            'count(//main/section[contains(@class,"panel")][@aria-labelledby="reverse-config"])',
        ));
        self::assertSame(1, (int) $xpath->evaluate(
            'count(//section[@aria-labelledby="reverse-status"]//ul[contains(@class,"diagnostic-command-list")][@role="list"][@aria-label="Host inspection commands"])',
        ));
        self::assertSame(2, (int) $xpath->evaluate(
            'count(//section[@aria-labelledby="reverse-status"]//ul[@role="list"][@aria-label="Host inspection commands"]/li/code[contains(@class,"command-snippet")])',
        ));
        self::assertSame('sudo systemctl status mcp-gateway-reverse-sshd.service --no-pager', trim((string) $xpath->evaluate(
            'string((//ul[@role="list"][@aria-label="Host inspection commands"]/li/code)[1])',
        )));
        self::assertSame('sudo ss -lntp', trim((string) $xpath->evaluate(
            'string((//ul[@role="list"][@aria-label="Host inspection commands"]/li/code)[2])',
        )));
        self::assertSame(0, (int) $xpath->evaluate(
            'count(//section[@aria-labelledby="reverse-status"]//p/code)',
        ));
        self::assertSame(1, (int) $xpath->evaluate(
            'count(//form[@method="post"]//label[@for="reverse_owner_password"])',
        ));
        self::assertSame(0, (int) $xpath->evaluate(
            'count(//form//label[@for="reverse_repair_password"])',
        ));
        self::assertSame(1, (int) $xpath->evaluate(
            'count(//form//div[contains(@class,"target-field-grid")]/div[@class="field"]/input[@id="reverse_control_host"])',
        ));
    }

    public function test_light_control_boundaries_meet_non_text_contrast_on_shared_surfaces(): void
    {
        $css = (string) file_get_contents(public_path('css/admin.css'));
        $luminance = static function (string $hex): float {
            $channels = array_map(static function (string $channel): float {
                $value = hexdec($channel) / 255;

                return $value <= 0.04045 ? $value / 12.92 : (($value + 0.055) / 1.055) ** 2.4;
            }, str_split($hex, 2));

            return 0.2126 * $channels[0] + 0.7152 * $channels[1] + 0.0722 * $channels[2];
        };
        self::assertSame(1, preg_match('/--ui-border-strong: #([a-f0-9]{6});/', $css, $border));
        foreach (['ui-surface', 'ui-canvas', 'ui-surface-subtle', 'ui-surface-hover'] as $token) {
            self::assertSame(1, preg_match('/--'.preg_quote($token, '/').': #([a-f0-9]{6});/', $css, $surface));
            $contrast = ($luminance($surface[1]) + 0.05) / ($luminance($border[1]) + 0.05);
            self::assertGreaterThanOrEqual(3.0, $contrast, $token.' control boundary contrast');
        }
    }

    public function test_target_wordpress_operation_uses_shared_admin_markup(): void
    {
        $source = file_get_contents(resource_path('views/admin/targets/connectors/wordpress/operations.blade.php'));
        $result = file_get_contents(resource_path('views/admin/targets/wordpress-bridge-info.blade.php'));
        self::assertIsString($source);
        self::assertIsString($result);
        self::assertStringContainsString('@can(\'wordpress.abilities.execute.readonly\', $target)', $source);
        self::assertStringContainsString('@csrf', $source);
        self::assertStringContainsString('class="panel panel-wide"', $source);
        self::assertStringContainsString('class="page-heading"', $result);
        self::assertStringContainsString('role="alert"', $result);
        self::assertStringContainsString('WordPress token renewal is unconfirmed', $result);
        self::assertStringContainsString('{{ $response }}', $result);
        self::assertStringContainsString('operation-result-preview', $result);
        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertStringContainsString('.operation-result-preview {', $css);
        self::assertStringContainsString('overflow-wrap: anywhere;', $css);
    }

    public function test_target_edit_reuses_shared_enrollment_grid_for_identity_and_full_width_guidance(): void
    {
        $owner = $this->owner();
        $target = Target::query()->create([
            'target_id' => 'layout-target',
            'display_name' => 'Layout Target',
            'connector_type' => 'ssh_direct',
        ]);
        $html = $this->actingAs($owner)->get(route('admin.targets.edit', [
            'target' => $target->target_id,
        ]))->assertOk()->getContent();
        $dom = new \DOMDocument;
        $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $xpath = new \DOMXPath($dom);
        self::assertSame(1, (int) $xpath->evaluate('count(//section[@aria-label="Target identity"]//form/div[contains(concat(" ",normalize-space(@class)," ")," target-field-grid ")])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//section[@aria-label="Target identity"]//form/div[contains(@class,"target-field-grid")]/div[@class="field"]/input[@id="target_id"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//section[@aria-label="Target identity"]//form/div[contains(@class,"target-field-grid")]/div[@class="field"]/input[@id="display_name"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//section[@aria-label="Target identity"]//form/div[contains(@class,"target-field-grid")]/div[contains(@class,"target-span-all")]/textarea[@id="ai_guidance"])'));
    }

    public function test_enrollment_options_follow_create_permission_and_connector_capabilities(): void
    {
        $this->actingAs($this->owner())
            ->get('/admin/targets/create?connector_type=arvancloud')
            ->assertOk()
            ->assertSee('value="arvancloud" selected', false)
            ->assertSee('API root examples and version paths')
            ->assertSee('Test connection');

        $administrator = User::query()->create([
            'name' => 'Target administrator', 'email' => 'target-admin-arvan@example.test',
            'password' => 'password', 'role' => GatewayRole::Administrator,
            'target_scope_mode' => TargetScopeMode::All, 'access_enabled' => true,
        ]);
        $this->actingAs($administrator)
            ->get('/admin/targets/create')
            ->assertOk()
            ->assertSee('value="arvancloud"', false)
            ->assertSee('Managed Reverse SSH')
            ->assertSee('Manual Reverse SSH');
        $arvan = $this->get('/admin/targets/create?connector_type=arvancloud')->assertOk()->getContent();
        self::assertMatchesRegularExpression('/<div[^>]*data-target-relay\s*>/', $arvan);
        $dom = new \DOMDocument;
        $dom->loadHTML($arvan, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $xpath = new \DOMXPath($dom);
        self::assertSame(1, (int) $xpath->evaluate('count(//select[@id="connector_type"]/option[@data-enrollment-password-required][@value="arvancloud"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//form[@id="target-create-form"]//input[@name="current_password"][not(@disabled)][not(ancestor::fieldset[@disabled])])'));
        DB::table('user_permission_denials')->insert(['user_id' => $administrator->id, 'permission' => 'targets.create']);
        $this->get('/admin/targets/create')->assertForbidden();
        $this->post('/admin/targets', ['connector_type' => 'arvancloud'])->assertForbidden();
    }

    public function test_rest_enrollment_reuses_native_shared_form_and_write_only_fields(): void
    {
        $html = $this->actingAs($this->owner())->get('/admin/targets/create?connector_type=generic_rest')
            ->assertOk()->assertSee('Generic REST API')->getContent();
        $dom = new \DOMDocument;
        $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $xpath = new \DOMXPath($dom);
        self::assertSame('multipart/form-data', $xpath->evaluate('string(//form[@id="target-create-form"]/@enctype)'));
        self::assertSame(1, (int) $xpath->evaluate('count(//fieldset[@data-connector-panel="generic_rest"][not(@disabled)])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//form[@id="target-create-form"]//input[@name="current_password"][not(@disabled)][not(ancestor::fieldset[@disabled])])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//input[@name="rest_auth_secret"][@type="password"][not(@value)])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//input[@name="rest_spec_file"][@type="file"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//select[@name="rest_doc_auth_mode"]/option[@value="api_credentials"])'));
        self::assertSame(0, (int) $xpath->evaluate('count(//form[@id="target-create-form"]//input[@name="reuse_saved_credential" or @name="rest_doc_reuse_saved_credential"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//button[@data-target-preflight][not(@disabled)])'));
    }

    public function test_rest_document_reuse_is_an_independent_write_only_edit_control(): void
    {
        $owner = $this->owner();
        $this->actingAs($owner);
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return str_ends_with($host, '.example.test') ? ['1.1.1.1'] : [];
            }
        });
        foreach (['basic', 'api_credentials', 'none'] as $mode) {
            $target = app(GenericRestTargetAdapter::class)->register([
                'target_id' => 'rest-document-ui-'.str_replace('_', '-', $mode),
                'display_name' => 'Document UI fixture',
                'rest_base_url' => 'https://api.example.test/v1',
                'rest_auth_mode' => 'bearer', 'rest_auth_secret' => 'fixture-api-material',
                'rest_spec_source' => 'url', 'rest_spec_url' => 'https://api.example.test/openapi.json',
                'rest_doc_auth_mode' => $mode,
                'rest_doc_auth_username' => 'fixture-document-user',
                'rest_doc_auth_secret' => 'fixture-document-material',
            ], $owner);
            $html = $this->get('/admin/targets/'.$target->target_id.'/edit?section=api-connection')
                ->assertOk()->assertDontSee('fixture-api-material')->assertDontSee('fixture-document-material')
                ->assertDontSee('fixture-document-user')->getContent();
            $dom = new \DOMDocument;
            $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
            $xpath = new \DOMXPath($dom);
            self::assertSame(1, (int) $xpath->evaluate('count(//input[@name="reuse_saved_credential"][@type="checkbox"][not(@checked)])'));
            self::assertSame($mode === 'basic' ? 1 : 0, (int) $xpath->evaluate(
                'count(//label[contains(., "Reuse saved document credential")]//input[@name="rest_doc_reuse_saved_credential"][@type="checkbox"][not(@checked)][@aria-describedby="rest-reuse-document-auth-help"])',
            ));
            self::assertSame(1, (int) $xpath->evaluate('count(//input[@name="rest_doc_auth_secret"][@type="password"][not(@value)])'));
        }
    }

    public function test_rest_manual_oauth_provider_help_matches_the_registered_grant(): void
    {
        $owner = $this->owner();
        $this->actingAs($owner);
        $this->app->instance(DnsResolver::class, new class implements DnsResolver
        {
            public function resolve(string $host, ?int $deadlineNs = null): array
            {
                return $host === 'api.example.test' ? ['1.1.1.1'] : [];
            }
        });
        $personalHelp = 'Manual authorization-code setup requires PKCE S256 support.';
        $serviceHelp = 'Enter the documented issuer and token endpoint. Use the registered client ID and the client authentication method configured at the provider.';

        foreach (['user_oauth', 'client_credentials'] as $mode) {
            $target = app(GenericRestTargetAdapter::class)->register([
                'target_id' => 'rest-ui-'.str_replace('_', '-', $mode),
                'display_name' => 'REST OAuth UI fixture',
                'rest_base_url' => 'https://api.example.test/v1',
                'rest_auth_mode' => $mode,
                'rest_spec_source' => 'none',
            ], $owner);
            $response = $this->get('/admin/targets/'.$target->target_id.'/rest-oauth-provider')
                ->assertOk()
                ->assertSee('Manual provider configuration')
                ->assertSee('id="rest-oauth-token_endpoint"', false);

            if ($mode === 'user_oauth') {
                $response->assertSee($personalHelp)
                    ->assertSee('issuer-bound callback URL')
                    ->assertSee('id="rest-oauth-authorization_endpoint"', false)
                    ->assertDontSee($serviceHelp);
            } else {
                $response->assertSee($serviceHelp)
                    ->assertDontSee($personalHelp)
                    ->assertDontSee('issuer-bound callback URL')
                    ->assertDontSee('id="rest-oauth-authorization_endpoint"', false);
            }
        }
    }

    public function test_endpoint_preflight_is_in_shared_enrollment_actions_for_both_connectors(): void
    {
        $this->actingAs($this->owner());

        foreach (['wp_ai_bridge', 'ssh_direct'] as $type) {
            $html = $this->get('/admin/targets/create?connector_type='.$type)
                ->assertOk()->getContent();

            $dom = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
            $xpath = new \DOMXPath($dom);

            self::assertSame(1, (int) $xpath->evaluate(
                'count(//form[@id="target-create-form"]/div[@data-target-actions]'
                .'//button[@type="submit"][@formnovalidate][@formaction])',
            ));
            self::assertSame(0, (int) $xpath->evaluate(
                'count(//fieldset[@data-connector-panel]//button[@formnovalidate][@formaction])',
            ));
            self::assertStringContainsString('Preflight is optional and read-only.', $html);
            self::assertStringContainsString('Register Target', $html);
        }

        session()->flash('target_endpoint_preflight', [
            'ok' => false,
            'message' => 'Unsafe <script>untrusted</script> result',
            'next_step' => 'Inspect Gateway DNS',
            'reference' => 'test-reference',
        ]);
        $this->get('/admin/targets/create?connector_type=ssh_direct')
            ->assertOk()
            ->assertSee('role="alert"', false)
            ->assertSee('Unsafe &lt;script&gt;untrusted&lt;/script&gt; result', false)
            ->assertDontSee('Unsafe <script>untrusted</script> result', false)
            ->assertSee('Inspect Gateway DNS');
    }

    public function test_successful_preflight_is_explicitly_bound_to_checked_fields_and_can_be_invalidated(): void
    {
        $this->actingAs($this->owner());
        foreach ([
            ['wp_ai_bridge', 'https://wordpress.example.test/path', ['base_url' => 'https://wordpress.example.test/path']],
            ['ssh_direct', '[2606:4700:4700::1111]:2222', ['ssh_host' => '[2606:4700:4700::1111]', 'ssh_port' => '2222']],
        ] as [$type, $subject, $fields]) {
            session()->flash('target_endpoint_preflight', [
                'ok' => true,
                'message' => 'Public destination observed.',
                'limitation' => 'This does not authorize a connection.',
                'checked_subject' => $subject,
                'checked_connector' => $type,
                'checked_fields' => $fields,
            ]);
            session()->flashInput(['connector_type' => $type, ...$fields]);
            $html = $this->get('/admin/targets/create?connector_type='.$type)
                ->assertOk()
                ->assertSee('Checked endpoint')
                ->assertSee('target-preflight-stale')
                ->getContent();
            self::assertStringContainsString('js/admin-forms.js?v=', $html);
            $behavior = (string) file_get_contents(public_path('js/admin-forms.js'));
            self::assertStringContainsString('const syncPreflight =', $behavior);
            self::assertStringContainsString('preflightInvalidated = true', $behavior);
            self::assertStringContainsString('Object.keys(checkedFields || {})', $behavior);

            $dom = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
            $xpath = new \DOMXPath($dom);
            self::assertSame(1, (int) $xpath->evaluate('count(//*[@id="target-endpoint-preflight"][@data-checked-connector])'));
            self::assertSame($type,
                $xpath->evaluate('string(//*[@id="target-endpoint-preflight"]/@data-checked-connector)'));
            $parsed = json_decode($xpath->evaluate(
                'string(//*[@id="target-endpoint-preflight"]/@data-checked-fields)',
            ), true, 512, JSON_THROW_ON_ERROR);
            self::assertSame($fields, $parsed);
            self::assertSame($subject,
                trim($xpath->evaluate('string(//*[@id="target-endpoint-preflight"]//code)')));
            self::assertSame(1, (int) $xpath->evaluate('count(//*[@id="target-preflight-stale"][@hidden][@role="status"])'));
        }
    }

    public function test_external_authorization_handoff_reuses_admin_layout_and_has_accessible_fallback(): void
    {
        $this->actingAs($this->owner());
        $target = new Target([
            'target_id' => 'generic-provider',
            'connector_type' => 'ssh_direct',
            'display_name' => 'Other connector',
        ]);
        $html = view('admin.targets.external-authorization', [
            'target' => $target,
            'destination' => 'https://consent.example.test/authorize?state=nonsecret&scope=read',
            'providerHost' => 'consent.example.test',
            'errors' => new ViewErrorBag,
        ])->render();

        $dom = new \DOMDocument;
        $previous = libxml_use_internal_errors(true);
        $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        $xpath = new \DOMXPath($dom);

        self::assertSame(1, (int) $xpath->evaluate(
            'count(//head/meta[@http-equiv="refresh"][starts-with(@content,"0;url=https://consent.example.test/")])',
        ));
        self::assertSame(1, (int) $xpath->evaluate(
            'count(//main//section[contains(@class,"panel")]/h1[@id="external-authorization-title"])',
        ));
        self::assertSame(1, (int) $xpath->evaluate(
            'count(//main//a[@rel="noreferrer noopener"][contains(@class,"button-primary")])',
        ));
        self::assertStringContainsString('Do not resubmit the connection form.', $html);
        self::assertStringContainsString('css/admin.css?v=', $html);
    }

    public function test_admin_stylesheet_is_versioned_from_release_identity(): void
    {
        $this->actingAs($this->owner())
            ->get('/admin/users/create')
            ->assertOk()
            ->assertSee(
                'css/admin.css?v='.trim((string) file_get_contents(base_path('VERSION'))).'-'
                .substr((string) hash_file('sha256', public_path('css/admin.css')), 0, 12), false,
            );
    }

    public function test_ai_connection_checkbox_is_a_separate_accessible_user_account_control(): void
    {
        $owner = $this->owner();
        $this->actingAs($owner);

        foreach (['/admin/users/create', '/admin/users/'.$owner->id.'/edit'] as $route) {
            $html = $this->get($route)->assertOk()->getContent();
            $dom = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
            $xpath = new \DOMXPath($dom);

            self::assertSame(1, (int) $xpath->evaluate(
                'count(//fieldset[legend[normalize-space(.)="AI / MCP connection"]]'
                .'//label[@for="ai_access_enabled"])',
            ));
            self::assertSame(1, (int) $xpath->evaluate(
                'count(//fieldset[legend[normalize-space(.)="AI / MCP connection"]]'
                .'//input[@type="checkbox"][@id="ai_access_enabled"]'
                .'[@name="ai_access_enabled"][@value="1"])',
            ));
            self::assertStringContainsString('independent of the account role', $html);
            self::assertStringContainsString('It never adds a Target or action permission.', $html);
        }
    }

    public function test_ssh_job_capture_help_shows_the_current_deployment_budget_without_adding_a_control(): void
    {
        $this->actingAs($this->owner());
        foreach ([
            1048576 => '1,048,576',
            3145729 => '3,145,729',
            9007199254740991 => '9,007,199,254,740,991',
        ] as $bytes => $formatted) {
            config(['ssh.job_output_capture_bytes' => (string) $bytes]);
            $this->get('/admin/operations')->assertOk()
                ->assertSee('New Job capture: '.$formatted.' bytes per stream (SSH_JOB_OUTPUT_CAPTURE_BYTES).')
                ->assertSee('Existing Jobs keep their capture budget; read windows are independent.')
                ->assertDontSee('spools stay at 1 MiB')
                ->assertDontSee('name="values[ssh_job_output_capture_bytes]"', false);
        }
        foreach ([0, '9007199254740992', 'PRIVATE_INVALID_FIXTURE', true, 1.5, null] as $invalid) {
            config(['ssh.job_output_capture_bytes' => $invalid]);
            $this->get('/admin/operations')->assertOk()
                ->assertSee('Invalid SSH_JOB_OUTPUT_CAPTURE_BYTES prevents new Jobs.')
                ->assertSee('Existing Jobs keep their capture budget; read windows are independent.')
                ->assertDontSee('New Job capture:')
                ->assertDontSee('PRIVATE_INVALID_FIXTURE');
        }
    }

    public function test_ssh_job_script_budget_uses_existing_accessible_owner_setting_fields(): void
    {
        $html = $this->actingAs($this->owner())
            ->get('/admin/operations')
            ->assertOk()
            ->assertSee('Maximum SSH Job script input (KiB)')
            ->getContent();

        $dom = new \DOMDocument;
        $previous = libxml_use_internal_errors(true);
        $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        $xpath = new \DOMXPath($dom);

        self::assertSame(1, (int) $xpath->evaluate(
            'count(//fieldset[legend[normalize-space(.)="Detached SSH Jobs"]]'
            .'//label[@for="setting_ssh_job_max_script_kib"])',
        ));
        self::assertSame(1, (int) $xpath->evaluate(
            'count(//fieldset[legend[normalize-space(.)="Detached SSH Jobs"]]'
            .'//input[@id="setting_ssh_job_max_script_kib"]'
            .'[@name="values[ssh_job_max_script_kib]"][@min="16"][@max="512"]'
            .'[@aria-describedby="setting_ssh_job_max_script_kib_info"])',
        ));
        self::assertSame(1, (int) $xpath->evaluate(
            'count(//fieldset[legend[normalize-space(.)="SSH commands"]]'
            .'//input[@id="setting_ssh_command_max_kib"])',
        ));

        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertStringContainsString(
            ".operations-field-grid {\n        grid-template-columns: minmax(0, 1fr);",
            $css,
        );
    }

    public function test_extended_sync_ssh_limits_remain_owner_only_accessible_numeric_controls(): void
    {
        $html = $this->actingAs($this->owner())
            ->get('/admin/operations')->assertOk()->getContent();
        $dom = new \DOMDocument;
        $previous = libxml_use_internal_errors(true);
        $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        $xpath = new \DOMXPath($dom);
        foreach ([
            'ssh_transfer_max_seconds' => ['min' => '5', 'max' => '3600'],
            'ssh_command_timeout_seconds' => ['min' => '15', 'max' => '600'],
        ] as $key => $range) {
            self::assertSame(1, (int) $xpath->evaluate(
                'count(//input[@type="number"][@id="setting_'.$key.'"]'
                .'[@name="values['.$key.']"][@min="'.$range['min'].'"][@max="'.$range['max'].'"]'
                .'[@aria-describedby="setting_'.$key.'_info"])',
            ));
        }
        self::assertStringContainsString('extended timeout requires suitable PHP', $html);
        self::assertStringContainsString('up to 600 seconds', $html);
    }

    public function test_target_ai_guidance_forms_reuse_accessible_shared_responsive_controls(): void
    {
        $owner = $this->owner();
        $target = Target::query()->create([
            'target_id' => 'note-ui',
            'display_name' => 'Production note editor',
            'connector_type' => 'ssh_direct',
            'ai_guidance' => "Production server\nExplain every change.",
        ]);
        $this->actingAs($owner);

        foreach ([
            '/admin/targets/create?connector_type=ssh_direct',
            '/admin/targets/create?connector_type=wp_ai_bridge',
            '/admin/targets/note-ui/edit',
        ] as $url) {
            $html = $this->get($url)->assertOk()->getContent();
            $dom = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
            $xpath = new \DOMXPath($dom);

            self::assertSame(1, (int) $xpath->evaluate(
                'count(//label[@for="ai_guidance"])',
            ));
            self::assertSame(1, (int) $xpath->evaluate(
                'count(//textarea[@id="ai_guidance"][@name="ai_guidance"][@rows="3"]'
                .'[@maxlength="800"][@aria-describedby="ai_guidance_help"])',
            ));
            self::assertSame(1, (int) $xpath->evaluate(
                'count(//p[@id="ai_guidance_help"][contains(@class,"field-help")])',
            ));
            self::assertStringContainsString('This is advice, not enforced approval.', $html);
            self::assertStringNotContainsString('name="approval_policy"', $html);
        }

        $edit = $this->get('/admin/targets/note-ui/edit')->assertOk()->getContent();
        self::assertStringContainsString("Production server\nExplain every change.", $edit);

        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertStringContainsString('.field textarea {', $css);
        self::assertStringContainsString('grid-template-columns: minmax(0, 1fr);', $css);
        self::assertStringContainsString('.target-ai-guidance-text {', $css);
        self::assertStringContainsString('white-space: pre-wrap;', $css);
        self::assertStringContainsString('overflow-wrap: anywhere;', $css);
    }

    public function test_adjacent_admin_panels_use_shared_spacing_without_page_specific_card_fixes(): void
    {
        $this->actingAs($this->owner())
            ->get('/admin/oauth-clients')
            ->assertOk()
            ->assertSee('class="panel panel-wide ai-client-authorizations"', false);

        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertStringContainsString('--ui-panel-stack-gap: 1.25rem;', $css);
        self::assertStringContainsString(
            '.main-content > :is(.panel, .content-grid, .content-stack) + :is(.panel, .content-grid, .content-stack)',
            $css,
        );
        self::assertStringContainsString('margin-block-start: var(--ui-panel-stack-gap);', $css);
        self::assertStringNotContainsString('.ai-client-authorizations {', $css);
        self::assertStringContainsString('.client-grant-revoke-form {', $css);

        $targetEditor = file_get_contents(resource_path('views/admin/targets/edit.blade.php'));
        self::assertIsString($targetEditor);
        self::assertSame(2, substr_count($targetEditor, '<section class="panel panel-wide target-enrollment"'));
        self::assertStringContainsString('admin-collapsible-panel', $targetEditor);
        self::assertStringContainsString('aria-labelledby="target-route-heading"', $targetEditor);
    }

    public function test_forms_share_the_same_inherited_admin_frame_without_an_outer_width_variant(): void
    {
        $owner = $this->owner();
        $managedUser = User::query()->create([
            'name' => 'Form layout operator',
            'email' => 'form-layout@example.test',
            'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::Selected->value,
            'access_enabled' => true,
        ]);
        $target = Target::query()->create([
            'target_id' => 'form-layout-wp',
            'display_name' => 'Form layout WordPress',
            'connector_type' => 'wp_ai_bridge',
        ]);
        $group = TargetGroup::query()->create(['name' => 'Form layout group']);
        $group->users()->attach($managedUser);
        $group->targets()->attach($target);
        $this->actingAs($owner);

        $destinations = [
            route('admin.users.create'),
            route('admin.users.edit', ['user' => $managedUser->id]),
            route('admin.users.publishing.index', ['user' => $managedUser->id]),
            route('admin.users.targets.edit', ['user' => $managedUser->id, 'target' => $target->target_id]),
            route('admin.target-groups.create'),
            route('admin.target-groups.edit', ['targetGroup' => $group->id]),
            route('admin.target-groups.users.edit', ['targetGroup' => $group->id, 'user' => $managedUser->id]),
            route('admin.target-groups.targets.edit', ['targetGroup' => $group->id, 'target' => $target->target_id]),
            route('admin.targets.create', ['connector_type' => 'wp_ai_bridge']),
            route('admin.targets.edit', ['target' => $target->target_id]),
        ];
        foreach ($destinations as $url) {
            $html = $this->get($url)->assertOk()->getContent();
            $document = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $document->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
            $xpath = new \DOMXPath($document);
            $main = '//main[contains(concat(" ", normalize-space(@class), " "), " form-page ")]';

            self::assertSame(1, (int) $xpath->evaluate('count('.$main.')'), $url);
            $workspace = '//div[contains(concat(" ",normalize-space(@class)," ")," admin-workspace ")]';
            self::assertSame(1, (int) $xpath->evaluate('count('.$workspace.'/header/div[contains(concat(" ",normalize-space(@class)," ")," shell ")])'), $url);
            self::assertSame(1, (int) $xpath->evaluate('count('.$workspace.'/main[@id="main-content"][contains(concat(" ",normalize-space(@class)," ")," shell ")])'), $url);
            self::assertSame(1, (int) $xpath->evaluate(
                'count('.$main.'/div[contains(concat(" ", normalize-space(@class), " "), " page-heading ")])',
            ), $url);
            self::assertSame(0, (int) $xpath->evaluate(
                'count('.$main.'//form[contains(concat(" ", normalize-space(@class), " "), " form-width ")])',
            ), $url);
            self::assertGreaterThan(0, (int) $xpath->evaluate(
                'count('.$main.'//form[@method="post"]//input[@name="_token"])',
            ), $url);
        }

        foreach (['/admin', '/admin/users', '/admin/target-groups', '/admin/targets', '/admin/oauth-clients'] as $url) {
            $this->get($url)->assertOk()->assertDontSee('main-content form-page', false)
                ->assertDontSee('admin-workspace form-workspace', false);
        }

        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertStringNotContainsString('form-workspace', (string) file_get_contents(resource_path('views/admin/layout.blade.php')));
        self::assertStringNotContainsString('--ui-workspace-max: 64rem;', $css);
        self::assertStringNotContainsString('max-width: 68rem;', $css);
        self::assertMatchesRegularExpression('/\.admin-shell\s+\.panel\s*\{[^}]*width:\s*100%;[^}]*max-width:\s*none;/s', $css);
        self::assertStringContainsString('--ui-workspace-max: 106rem;', $css);
        self::assertStringNotContainsString('.main-content.form-page {', $css);
        self::assertSame(1, preg_match('/\\.shell\\s*\\{([^}]+)\\}/s', $css, $shell));
        self::assertStringContainsString('max-width: var(--ui-workspace-max);', $shell[1]);
        self::assertStringContainsString('margin-inline: auto;', $shell[1]);
        self::assertStringContainsString('.form-page .form-stack:not(.form-stack-wide) > .field,', $css);
        self::assertStringNotContainsString('.form-width {', $css);
        self::assertStringNotContainsString('max-width: 54rem;', $css);
    }

    public function test_shared_permission_badges_and_ai_client_lifecycle_cards_preserve_content_and_hierarchy(): void
    {
        $this->actingAs($this->owner())->get('/admin/users/create')
            ->assertOk()
            ->assertSee('Inspect WordPress abilities')
            ->assertSee(GatewayPermission::WordpressAbilitiesExecuteReadonly->title());

        $html = $this->get('/admin/oauth-clients')->assertOk()->getContent();
        $document = new \DOMDocument;
        $previous = libxml_use_internal_errors(true);
        $document->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        $xpath = new \DOMXPath($document);
        $note = '//main/aside[contains(concat(" ",normalize-space(@class)," ")," panel-note ")]';
        $cards = $note.'/div[contains(concat(" ",normalize-space(@class)," ")," lifecycle-cards ")]/article[contains(concat(" ",normalize-space(@class)," ")," lifecycle-card ")]';
        self::assertSame(1, (int) $xpath->evaluate('count('.$note.')'));
        self::assertSame('client-lifecycle-title', $xpath->evaluate('string('.$note.'/@aria-labelledby)'));
        self::assertSame('Client profile management', trim($xpath->evaluate('string('.$note.'/h2[@id="client-lifecycle-title"])')));
        self::assertSame(1, (int) $xpath->evaluate('count('.$note.'/p[contains(@class,"field-help")])'));
        self::assertSame(3, (int) $xpath->evaluate('count('.$cards.')'));
        self::assertSame(['Finding profiles', 'Automatic retirement', 'Administrator actions'], array_map(
            static fn (\DOMNode $node): string => trim($node->textContent),
            iterator_to_array($xpath->query($cards.'/div[contains(@class,"lifecycle-card-heading")]/h3')),
        ));
        foreach ($xpath->query($cards) as $card) {
            self::assertSame(1, (int) $xpath->evaluate('count(.//span[@aria-hidden="true"]/svg[@focusable="false"])', $card));
            self::assertSame(1, (int) $xpath->evaluate('count(./p)', $card));
        }
        self::assertSame(1, (int) $xpath->evaluate('count('.$note.'/preceding-sibling::*[1][self::section[contains(concat(" ",normalize-space(@class)," ")," panel ")]])'));
        self::assertSame(1, (int) $xpath->evaluate('count('.$note.'/following-sibling::*[1][self::section[contains(concat(" ",normalize-space(@class)," ")," ai-client-authorizations ")]])'));
        $paragraphs = array_map(static fn (\DOMNode $node): string => trim($node->textContent), iterator_to_array($xpath->query($cards.'/p')));
        self::assertSame([
            'Configured profiles always appear above. DCR profiles are paginated and the Exact profile key filter below can find an older record.',
            'Registered identities remain immutable; only never-authorized clients older than 24 hours may be retired automatically under admission pressure.',
            'The administrator CLI can explicitly disable a DCR client and retire its unused registration after consent revocation. Retirement frees one slot without deleting identity history or restoring credentials; it cannot be reversed.',
        ], $paragraphs);
        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertMatchesRegularExpression('/\.permission-copy\s*\{\s*flex:\s*1 1 0;/s', $css);
        self::assertMatchesRegularExpression('/\.permission-heading\s*\{[^}]*min-inline-size:\s*0;[^}]*flex-wrap:\s*wrap;/s', $css);
        self::assertMatchesRegularExpression('/\.permission-scope\s*\{[^}]*margin-inline-start:\s*auto;[^}]*max-inline-size:\s*100%;[^}]*white-space:\s*normal;[^}]*overflow-wrap:\s*anywhere;/s', $css);
        self::assertSame(1, preg_match('/\.panel-note\s*\{([^}]+)\}/s', $css, $noteRule));
        self::assertStringContainsString('margin-block: var(--ui-panel-stack-gap);', $noteRule[1]);
        self::assertStringNotContainsString('column', $noteRule[1]);
        self::assertSame(1, preg_match('/\.reading-width\s*\{[^}]*max-width:\s*70ch;/s', $css));
        self::assertStringContainsString('.lifecycle-cards {', $css);
        self::assertStringContainsString('grid-template-columns: repeat(auto-fit, minmax(min(100%, 19rem), 1fr));', $css);
        self::assertStringContainsString('.lifecycle-card-heading {', $css);
        self::assertStringContainsString('.lifecycle-icon svg {', $css);
        self::assertStringNotContainsString('.explanation-list', $css);
    }

    public function test_shared_admin_headings_wrap_valid_long_target_names_and_tables_follow_direction(): void
    {
        $name = str_repeat('L', 160);
        Target::query()->create([
            'target_id' => 'long-heading',
            'display_name' => $name,
            'connector_type' => 'wp_ai_bridge',
        ]);
        $owner = $this->owner();
        $this->actingAs($owner)
            ->get('/admin/targets/long-heading')
            ->assertOk()
            ->assertSee('<h1>'.$name.'</h1>', false);
        $this->actingAs($owner)
            ->get('/admin/targets')
            ->assertOk()
            ->assertSee($name)
            ->assertSee('<th scope="col">Actions</th>', false)
            ->assertSee('class="table-wrap targets-table-wrap"', false);

        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertMatchesRegularExpression(
            '/\.page-heading\s*>\s*:first-child,\s*\.section-heading\s*>\s*:first-child\s*\{\s*min-width:\s*0;\s*\}/',
            $css,
        );
        self::assertMatchesRegularExpression(
            '/h1,\s*h2\s*\{[^}]*overflow-wrap:\s*anywhere;/s',
            $css,
        );
        self::assertMatchesRegularExpression(
            '/\.table-wrap\s*\{[^}]*position:\s*relative;[^}]*overflow-x:\s*auto;/s',
            $css,
        );
        self::assertMatchesRegularExpression('/th,\s*td\s*\{[^}]*text-align:\s*start;/s', $css);
        self::assertMatchesRegularExpression('/\.table-action\s*\{\s*text-align:\s*end;/s', $css);
    }

    public function test_dense_operational_tables_preserve_headers_and_opt_in_to_readable_identity_columns(): void
    {
        $target = Target::query()->create([
            'target_id' => 'ui-wordpress-reassigning',
            'display_name' => 'UI WordPress reassigning',
            'connector_type' => 'wp_ai_bridge',
            'connection_state' => 'reassigning',
        ]);
        $this->actingAs($this->owner());
        app(ActivityRecorder::class)->recordRequired(
            '00000000-0000-4000-8000-000000000001',
            'fixture-readability',
            'unknown',
            $target,
            'fixture_unknown',
        );

        foreach (['/admin' => [2, 2], '/admin/activity' => [1, 3]] as $url => [$tableCount, $identityCount]) {
            $html = $this->get($url)->assertOk()->getContent();
            $document = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $document->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
            $xpath = new \DOMXPath($document);
            $readable = '//table[contains(concat(" ", normalize-space(@class), " "), " table-readable ")]';

            self::assertSame($tableCount, (int) $xpath->evaluate('count('.$readable.')'));
            self::assertSame($identityCount, (int) $xpath->evaluate(
                'count('.$readable.'/thead/tr/th[@scope="col"][@class="table-identity"])',
            ));
            self::assertSame($tableCount, (int) $xpath->evaluate(
                'count(//div[@class="table-wrap"]/table[@class="table-readable"]/tbody)',
            ));
            self::assertStringContainsString('ui-wordpress-reassigning', $html);
            self::assertSame(0, (int) $xpath->evaluate('count('.$readable.'[@role="presentation"])'));
        }

        $this->get('/admin/targets')->assertOk()->assertDontSee('table-readable', false);
        $this->get('/admin/users')->assertOk()->assertDontSee('table-readable', false);

        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertMatchesRegularExpression('/table\.table-readable\s*\{\s*min-inline-size:\s*48rem;\s*\}/', $css);
        self::assertMatchesRegularExpression('/\.table-readable\s+\.table-identity\s*\{\s*min-inline-size:\s*12rem;\s*\}/', $css);
    }

    public function test_permission_controls_explain_title_scope_and_effective_behavior(): void
    {
        $response = $this->actingAs($this->owner())
            ->get('/admin/users/create');

        $response
            ->assertOk()
            ->assertSee('Remove Targets')
            ->assertSee('targets.remove')
            ->assertSee('Target-scoped')
            ->assertSee('effective Target scope')
            ->assertSee('not limited to Targets the user created');
    }

    public function test_target_inventory_separates_connection_oauth_and_pause_without_false_required_label(): void
    {
        $withStoredOauth = Target::query()->create([
            'target_id' => 'wp-stored',
            'display_name' => 'Stored OAuth WordPress',
            'connector_type' => 'wp_ai_bridge',
        ]);
        $withStoredOauth->forceFill(['connection_state' => 'connected'])->save();
        TargetCredential::query()->create([
            'target_record_id' => $withStoredOauth->getKey(),
            'connector_type' => 'wp_ai_bridge',
            'purpose' => 'wordpress_oauth',
            'encrypted_payload' => 'opaque-test-fixture',
        ]);
        $withoutOauth = Target::query()->create([
            'target_id' => 'wp-no-credential',
            'display_name' => 'No OAuth WordPress',
            'connector_type' => 'wp_ai_bridge',
        ]);
        $withoutOauth->forceFill(['connection_state' => 'connected'])->save();
        $pausedSsh = Target::query()->create([
            'target_id' => 'ssh-paused-list',
            'display_name' => 'Paused SSH',
            'connector_type' => 'ssh_direct',
        ]);
        $pausedSsh->forceFill([
            'connection_state' => 'connected',
            'operations_paused' => true,
        ])->save();

        $html = $this->actingAs($this->owner())->get('/admin/targets')
            ->assertOk()
            ->assertSee('<th scope="col">Route</th>', false)
            ->assertSee('<th scope="col">Operations</th>', false)
            ->assertSee('<th scope="col">Actions</th>', false)
            ->assertSee('class="targets-table route-grid"', false)
            ->assertSee('class="target-action-confirm"', false)
            ->assertSee('Confirm Pause')
            ->assertSee('Confirm Resume')
            ->getContent();

        preg_match_all('/<tbody>.*?<\/tbody>/s', $html, $tables);
        self::assertCount(1, $tables[0]);
        preg_match_all('/<tr>.*?<\/tr>/s', $tables[0][0], $rows);
        $rowFor = static function (string $id) use ($rows): string {
            foreach ($rows[0] as $row) {
                if (str_contains($row, '>'.$id.'</code>')) {
                    return $row;
                }
            }

            return '';
        };
        $storedRow = $rowFor('wp-stored');
        self::assertNotSame('', $storedRow);
        self::assertStringContainsString('WordPress authorization stored', $storedRow);
        self::assertStringNotContainsString('WordPress authorization required', $storedRow);
        self::assertStringContainsString('Connected', $storedRow);
        self::assertStringContainsString('Enabled', $storedRow);

        $missingRow = $rowFor('wp-no-credential');
        self::assertNotSame('', $missingRow);
        self::assertStringContainsString('WordPress authorization required', $missingRow);

        $pausedRow = $rowFor('ssh-paused-list');
        self::assertNotSame('', $pausedRow);
        self::assertStringContainsString('Connected', $pausedRow);
        self::assertStringContainsString('Paused', $pausedRow);
        self::assertStringContainsString('Confirm Resume', $pausedRow);
        self::assertStringNotContainsString('Confirm Pause', $pausedRow);

        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertStringContainsString('.targets-table', $css);
        self::assertStringContainsString('.targets-mobile-label', $css);
        self::assertStringContainsString('@media (max-width: 30rem)', $css);
        self::assertStringContainsString('.target-action-confirm > summary:focus-visible', $css);

        $operator = User::query()->create([
            'name' => 'Read-only inventory operator',
            'email' => 'targets-list-'.uniqid().'@example.test',
            'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::All->value,
            'access_enabled' => true,
        ]);
        $this->actingAs($operator)->get('/admin/targets')
            ->assertOk()
            ->assertSee('Inspect')
            ->assertDontSee('Confirm Pause')
            ->assertDontSee('Confirm Resume')
            ->assertDontSee('class="target-action-confirm"', false);
    }

    public function test_inventory_pause_controls_use_a_bounded_permission_projection(): void
    {
        $admin = User::query()->create([
            'name' => 'Inventory administrator',
            'email' => 'inventory-performance@example.test',
            'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Administrator,
            'target_scope_mode' => TargetScopeMode::All,
            'access_enabled' => true,
        ]);
        $seed = static function (int $i): Target {
            return Target::query()->create([
                'target_id' => sprintf('inventory-%03d', $i),
                'display_name' => sprintf('Inventory %03d', $i),
                'connector_type' => 'generic_mcp',
            ]);
        };
        $seed(1);
        $this->actingAs($admin);
        $render = function (int $expectedRows): int {
            DB::flushQueryLog();
            DB::enableQueryLog();
            try {
                $response = $this->get('/admin/targets')->assertOk();
                self::assertSame($expectedRows, substr_count((string) $response->getContent(), 'class="target-action-confirm"'));

                return count(DB::getQueryLog());
            } finally {
                DB::disableQueryLog();
                DB::flushQueryLog();
            }
        };
        $singleQueries = $render(1);
        for ($i = 2; $i <= 50; $i++) {
            $seed($i);
        }
        $pageQueries = $render(25);
        self::assertSame($singleQueries, $pageQueries, "Inventory rendered 1 row using $singleQueries queries and 25 rows using $pageQueries queries.");
    }

    public function test_inventory_pause_controls_preserve_selected_scope_and_each_deny_layer(): void
    {
        $admin = User::query()->create([
            'name' => 'Scoped inventory administrator',
            'email' => 'inventory-scoped@example.test',
            'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Administrator,
            'target_scope_mode' => TargetScopeMode::Selected,
            'access_enabled' => true,
            'self_created_target_access' => true,
        ]);
        $targets = [];
        foreach (['allowed', 'target-denied', 'group-denied', 'hidden', 'direct-denied', 'self-created'] as $id) {
            $targets[$id] = Target::query()->forceCreate([
                'target_id' => $id,
                'display_name' => $id,
                'connector_type' => 'generic_mcp',
                'created_by_user_id' => $id === 'self-created' ? $admin->getKey() : null,
            ]);
        }
        $targets['self-created']->forceFill(['operations_paused' => true])->save();
        $group = TargetGroup::query()->create(['name' => 'Restricted operations']);
        $group->users()->attach($admin->getKey());
        $group->targets()->attach([$targets['group-denied']->getKey(), $targets['direct-denied']->getKey()]);
        $permission = GatewayPermission::TargetsOperationsManage->value;
        DB::table('target_group_permission_denials')->insert([
            'target_group_id' => $group->getKey(), 'permission' => $permission,
        ]);
        DB::table('user_target_permission_denials')->insert([
            'user_id' => $admin->getKey(), 'target_record_id' => $targets['target-denied']->getKey(), 'permission' => $permission,
        ]);
        foreach (['allowed' => true, 'target-denied' => true, 'direct-denied' => false] as $id => $allowed) {
            DB::table('user_target_access')->insert([
                'user_id' => $admin->getKey(), 'target_record_id' => $targets[$id]->getKey(), 'allowed' => $allowed,
            ]);
        }
        $action = static fn (string $id): string => 'action="'.route('admin.targets.operations.update', ['target' => $id]).'"';
        $this->actingAs($admin);
        $response = $this->get('/admin/targets')->assertOk();
        foreach (['allowed', 'self-created'] as $id) {
            $response->assertSee($action($id), false);
        }
        foreach (['target-denied', 'group-denied'] as $id) {
            $response->assertSee('>'.$id.'</code>', false)->assertDontSee($action($id), false);
        }
        foreach (['hidden', 'direct-denied'] as $id) {
            $response->assertDontSee('>'.$id.'</code>', false)->assertDontSee($action($id), false);
        }
        $response->assertSee('Confirm Pause')->assertSee('Confirm Resume');

        DB::table('user_permission_denials')->insert(['user_id' => $admin->getKey(), 'permission' => $permission]);
        $this->get('/admin/targets')->assertOk()->assertDontSee('class="target-action-confirm"', false);
        $this->post('/admin/targets/allowed/operations', ['state' => 'paused'])->assertForbidden();
        self::assertFalse($targets['allowed']->fresh()->operations_paused);
        $this->actingAs($this->owner())->get('/admin/targets')->assertOk()
            ->assertSee($action('target-denied'), false)->assertSee($action('group-denied'), false);
    }

    public function test_target_inventory_labels_unsupported_historical_connectors_without_reclassifying_them(): void
    {
        $legacy = Target::query()->create([
            'target_id' => 'legacy-unsupported',
            'display_name' => 'Historical connector',
            'connector_type' => 'ssh_direct',
        ]);
        // The immutable model disallows new unsupported connector types; only
        // previously persisted historical records may still have one.
        DB::table('targets')->where('id', $legacy->getKey())
            ->update(['connector_type' => 'unrecognized_connector']);

        Target::query()->create([
            'target_id' => 'supported-ssh',
            'display_name' => 'Supported SSH',
            'connector_type' => 'ssh_direct',
        ]);
        Target::query()->create([
            'target_id' => 'supported-wordpress',
            'display_name' => 'Supported WordPress',
            'connector_type' => 'wp_ai_bridge',
        ]);

        $html = $this->actingAs($this->owner())
            ->get('/admin/targets')
            ->assertOk()
            ->getContent();
        $document = new \DOMDocument;
        $previous = libxml_use_internal_errors(true);
        $document->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        $xpath = new \DOMXPath($document);

        $connectorLabelFor = static function (string $targetId) use ($xpath): array {
            $cell = $xpath->query(
                '//table[contains(concat(" ", normalize-space(@class), " "), " targets-table ")]'
                .'/tbody/tr[td[1]//code[text()="'.$targetId.'"]]/td[2]',
            )->item(0);
            self::assertInstanceOf(\DOMElement::class, $cell);

            return [
                trim($xpath->evaluate('string(.//strong)', $cell)),
                trim($xpath->evaluate('string(.//code)', $cell)),
            ];
        };

        self::assertSame(['Unsupported connector', 'unrecognized_connector'], $connectorLabelFor('legacy-unsupported'));
        self::assertSame(['SSH', 'ssh_direct'], $connectorLabelFor('supported-ssh'));
        self::assertSame(['WordPress (WP AI Bridge)', 'wp_ai_bridge'], $connectorLabelFor('supported-wordpress'));
        self::assertSame('unrecognized_connector', DB::table('targets')->where('id', $legacy->getKey())->value('connector_type'));
    }

    public function test_unsupported_target_details_keep_independent_route_failure_and_neutral_connector_explanation(): void
    {
        $owner = $this->owner();
        $relay = ConnectionRelay::query()->create([
            'relay_id' => 'historical-relay', 'display_name' => 'Disabled Relay',
            'control_host' => '198.51.100.42', 'control_port' => 22,
            'control_user' => 'relay-user', 'control_host_key' => 'ssh-ed25519 synthetic-display-only',
            'local_socks_port' => 46902,
        ]);
        foreach (['historical-route', 'historical-direct'] as $id) {
            $target = Target::query()->create([
                'target_id' => $id, 'display_name' => $id, 'connector_type' => 'wp_ai_bridge',
            ]);
            DB::table('targets')->where('id', $target->getKey())->update([
                'connector_type' => 'historical_protocol',
                'relay_record_id' => $id === 'historical-route' ? $relay->getKey() : null,
            ]);
        }
        $summary = app(TargetDashboardOverview::class)->forUser($owner);
        self::assertSame(1, $summary['attentionCount']);
        self::assertSame(['historical-route'], array_map(static fn (Target $target): string => $target->target_id, $summary['reviewTargets']));
        $this->actingAs($owner)->get('/admin/targets?needs_review=1')->assertOk()
            ->assertSee('historical-route')->assertDontSee('historical-direct');
        $this->get('/admin/targets/historical-route')->assertOk()->assertSee('Route unavailable')
            ->assertSee('No supported connector evidence is available.')
            ->assertSee('Connector operations are unavailable.')
            ->assertDontSee('Authorize WordPress')->assertDontSee('Verify SSH host and login');
        $this->get('/admin/targets/historical-direct')->assertOk()
            ->assertDontSee('Route unavailable')->assertSee('No supported connector evidence is available.');
    }

    public function test_target_entry_remains_neutral_and_available_connectors_have_registration_flows(): void
    {
        $owner = $this->owner();

        $this->actingAs($owner)
            ->get('/admin/targets')
            ->assertOk()
            ->assertSee('Add Target')
            ->assertDontSee('Add WordPress Target');

        $this->actingAs($owner)
            ->get('/admin/targets/create')
            ->assertOk()
            ->assertSee('WordPress (WP AI Bridge)')
            ->assertSee('Direct SSH')
            ->assertSee('value="wp_ai_bridge"', false)
            ->assertSee('value="ssh_direct"', false)
            ->assertDontSee('value="ai_server_agent"', false)
            ->assertSee('WordPress public HTTP or HTTPS URL')
            ->assertSee('Trusted OpenSSH server public host key')
            ->assertSee('separate trusted channel')
            ->assertSee('Password only')
            ->assertSee('Private key only')
            ->assertDontSee('Password + private key')
            ->assertSee('name="connector_type"', false)
            ->assertSee('data-connector-panel="wp_ai_bridge"', false)
            ->assertSee('data-connector-panel="ssh_direct"', false)
            ->assertDontSee('data-target-ssh-shortcut', false)
            ->assertDontSee('SSH connection methods');
    }

    public function test_user_and_group_denials_are_grouped_without_exposing_future_connectors_as_active(): void
    {
        $owner = $this->owner();

        foreach (['/admin/users/create', '/admin/target-groups/create'] as $url) {
            $this->actingAs($owner)->get($url)
                ->assertOk()
                ->assertSee('Shared Target management')
                ->assertSee('WordPress (WP AI Bridge)')
                ->assertSee('ArvanCloud API')
                ->assertSee('Direct SSH')
                ->assertDontSee('AI Server Agent')
                ->assertDontSee('View paused Agent permission identifiers (read-only)')
                ->assertDontSee('SSH settings require an authorized Owner editor');
        }

        $createUser = $this->actingAs($owner)->get('/admin/users/create')->assertOk()
            ->assertSee('Gateway administration')
            ->assertSee('new users default DENY')
            ->assertSee('New users: all three SSH Denies are checked for safety.')
            ->assertSee('ssh_permissions_reviewed')
            ->assertSee('Owner bypasses every permission and Target restriction for recovery')
            ->assertSee('confirm_ssh_permission_changes')
            ->assertSee('value="ssh.command.run"', false)
            ->assertSee('value="ssh.file.read"', false)
            ->assertSee('value="ssh.file.write"', false);
        foreach (GatewayPermission::sshCapabilities() as $permission) {
            self::assertMatchesRegularExpression(
                '/<input[^>]*name="denied_permissions\[\]"[^>]*value="'.preg_quote($permission->value, '/').'"[^>]*checked/s',
                $createUser->getContent(),
            );
        }
        $this->actingAs($owner)->get('/admin/target-groups/create')
            ->assertSee('Checked = DENY')
            ->assertSee('Active · deny-only')
            ->assertSee('confirm_ssh_group_changes')
            ->assertSee('value="ssh.command.run"', false);
        self::assertSame('gateway', GatewayPermission::SecurityManage->adminGroup());
        self::assertSame('targets', GatewayPermission::TargetsView->adminGroup());
        self::assertSame('wordpress', GatewayPermission::WordpressAbilitiesInspect->adminGroup());
        self::assertSame('arvancloud', GatewayPermission::ArvanApiRead->adminGroup());
        self::assertSame('ssh', GatewayPermission::SshCommandRun->adminGroup());
        self::assertNull(GatewayPermission::tryFrom('agent.command.run'));
        self::assertTrue(collect(GatewayPermission::cases())->every(
            static fn (GatewayPermission $permission): bool => ! str_starts_with($permission->value, 'agent.')));
    }

    public function test_specific_wordpress_target_hides_other_connector_permissions_but_preserves_old_denials(): void
    {
        $owner = $this->owner();
        $operator = User::query()->create([
            'name' => 'Operator',
            'email' => 'operator-'.uniqid().'@example.test',
            'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::Selected->value,
            'access_enabled' => true,
        ]);
        $target = Target::query()->create([
            'target_id' => 'wp-demo',
            'display_name' => 'WP Demo',
            'connector_type' => 'wp_ai_bridge',
        ]);
        DB::table('user_target_permission_denials')->insert([
            'user_id' => $operator->getKey(),
            'target_record_id' => $target->getKey(),
            'permission' => GatewayPermission::SshCommandRun->value,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        $this->actingAs($owner)
            ->get('/admin/users/'.$operator->getKey().'/targets/'.$target->target_id.'/edit')
            ->assertOk()
            ->assertSee('Shared Target management')
            ->assertSee('WordPress (WP AI Bridge)')
            ->assertDontSee('Review reserved permission definitions')
            ->assertDontSee('Run SSH remote commands')
            ->assertDontSee('AI Server Agent')
            ->assertSee('name="denied_permissions[]" value="ssh.command.run"', false)
            ->assertSee('Existing restrictions for other connector types are preserved');
    }

    public function test_direct_ssh_target_user_scope_edits_show_live_deny_only_controls_not_reserved_definitions(): void
    {
        $owner = $this->owner();
        $operator = User::query()->create([
            'name' => 'SSH operator',
            'email' => 'ssh-ui-'.uniqid().'@example.test',
            'password' => 'DifferentHorse!234',
            'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::Selected->value,
            'access_enabled' => true,
        ]);
        $target = Target::query()->create([
            'target_id' => 'ssh-ui-target', 'display_name' => 'SSH Target',
            'connector_type' => 'ssh_direct',
        ]);
        $this->actingAs($owner)->get('/admin/users/'.$operator->getKey().'/targets/'.$target->target_id.'/edit')
            ->assertOk()
            ->assertSee('Direct SSH')
            ->assertSee('Active · Target-specific denies')
            ->assertSee('value="ssh.command.run"', false)
            ->assertSee('value="ssh.file.read"', false)
            ->assertSee('value="ssh.file.write"', false)
            ->assertSee('confirm_ssh_target_changes')
            ->assertDontSee('View paused Agent permission identifiers');
    }

    public function test_group_and_user_edit_preserve_stored_future_denials_as_hidden_values(): void
    {
        $owner = $this->owner();
        $group = TargetGroup::query()->create(['name' => 'Mixed connector group']);
        DB::table('target_group_permission_denials')->insert([
            'target_group_id' => $group->getKey(),
            'permission' => GatewayPermission::SshCommandRun->value,
            'created_at' => now(),
            'updated_at' => now(),
        ]);
        $operator = User::query()->create([
            'name' => 'Operator',
            'email' => 'operator-'.uniqid().'@example.test',
            'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::Selected->value,
            'access_enabled' => true,
        ]);
        DB::table('user_permission_denials')->insert([
            'user_id' => $operator->getKey(),
            'permission' => GatewayPermission::SshCommandRun->value,
            'created_at' => now(),
            'updated_at' => now(),
        ]);

        $this->actingAs($owner)->get('/admin/target-groups/'.$group->getKey().'/edit')
            ->assertOk()
            ->assertSee('value="ssh.command.run"', false)
            ->assertSee('confirm_ssh_group_changes')
            ->assertDontSee('Existing denial retained');
        $this->actingAs($owner)->get('/admin/users/'.$operator->getKey().'/edit')
            ->assertOk()
            ->assertSee('ssh.command.run')
            ->assertSee('confirm_ssh_permission_changes')
            ->assertDontSee('Existing denial retained');
    }

    public function test_ai_client_registry_paginates_durable_history_and_supports_exact_profile_lookup(): void
    {
        $profiles = [];
        $clients = [];
        for ($i = 0; $i < 53; $i++) {
            $profile = 'dcr_'.str_pad(dechex($i), 32, '0', STR_PAD_LEFT);
            $client = 'dcr_'.str_pad(dechex($i), 48, '0', STR_PAD_LEFT);
            $profiles[] = [
                'profile_key' => $profile, 'client_id' => $client,
                'auth_strategy' => 'dcr_client_secret_post',
                'generation' => 1, 'disabled_at' => null,
                'created_at' => now()->addSeconds($i), 'updated_at' => now(),
            ];
            $clients[] = [
                'profile_key' => $profile, 'client_id' => $client,
                'display_name' => 'ChatGPT (DCR)', 'secret_hash' => hash('sha256', $client),
                'redirect_uris' => json_encode(['https://chatgpt.com/connector_platform_oauth_redirect'], JSON_THROW_ON_ERROR),
                'retired_at' => $i === 0 ? now() : null,
                'created_at' => now()->addSeconds($i), 'updated_at' => now(),
            ];
        }
        foreach (array_chunk($profiles, 40) as $rows) {
            DB::table('oauth_client_profiles')->insert($rows);
        }
        foreach (array_chunk($clients, 40) as $rows) {
            DB::table('oauth_dcr_clients')->insert($rows);
        }

        $this->actingAs($this->owner());
        $first = $this->get('/admin/oauth-clients')->assertOk()->assertSee('DCR client profile pages');
        self::assertSame(50, substr_count($first->getContent(), '<code>dcr_client_secret_post</code>'));
        $first->assertDontSee('<code>dcr_'.str_pad('0', 32, '0', STR_PAD_LEFT).'</code>', false)
            ->assertSee('clients_page=2');

        $second = $this->get('/admin/oauth-clients?clients_page=2')->assertOk();
        self::assertSame(3, substr_count($second->getContent(), '<code>dcr_client_secret_post</code>'));
        $second->assertSee('<code>dcr_'.str_pad('0', 32, '0', STR_PAD_LEFT).'</code>', false)
            ->assertSee('Retired (permanent)');

        $filtered = $this->get('/admin/oauth-clients?profile=dcr_'.str_pad('0', 32, '0', STR_PAD_LEFT))
            ->assertOk();
        self::assertSame(1, substr_count($filtered->getContent(), '<code>dcr_client_secret_post</code>'));
    }

    public function test_access_recovery_pages_keep_the_shared_shell_and_native_sign_out(): void
    {
        $viewer = User::query()->create([
            'name' => 'Restricted fixture', 'email' => 'restricted-presentation@example.test',
            'password' => 'CorrectHorse!234', 'role' => GatewayRole::Viewer,
            'target_scope_mode' => TargetScopeMode::All, 'access_enabled' => true,
        ]);
        DB::table('user_permission_denials')->insert([
            'user_id' => $viewer->id, 'permission' => GatewayPermission::DashboardView->value,
            'created_at' => now(), 'updated_at' => now(),
        ]);
        $denied = $this->actingAs($viewer)->get('/admin')->assertForbidden()->getContent();

        foreach ([GatewayPermission::TargetsView, GatewayPermission::ActivityView, GatewayPermission::GatewayConnectionView] as $permission) {
            DB::table('user_permission_denials')->insert([
                'user_id' => $viewer->id, 'permission' => $permission->value,
                'created_at' => now(), 'updated_at' => now(),
            ]);
        }
        $noAccess = $this->get('/admin/access')->assertOk()->getContent();

        foreach ([[$denied, 'administration-denied-title'], [$noAccess, 'administration-access-title']] as [$html, $titleId]) {
            $document = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $document->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
            $xpath = new \DOMXPath($document);

            self::assertSame(1, (int) $xpath->evaluate('count(//a[@class="skip-link"][@href="#main-content"])'));
            self::assertSame(1, (int) $xpath->evaluate('count(//main[@id="main-content"][@tabindex="-1"]//h1[@id="'.$titleId.'"])'));
            self::assertSame(1, (int) $xpath->evaluate('count(//main//section[@aria-labelledby="'.$titleId.'"])'));
            self::assertSame(1, (int) $xpath->evaluate('count(//main//form[@method="post"][@action="'.route('admin.logout').'"]//input[@name="_token"])'));
            self::assertSame(1, (int) $xpath->evaluate('count(//main//form[@action="'.route('admin.logout').'"]//button[@type="submit"])'));
        }
    }

    public function test_permission_options_visibly_name_denial_and_user_creation_keeps_primary_fields_outside_advanced_restrictions(): void
    {
        $html = $this->actingAs($this->owner())->get('/admin/users/create')->assertOk()->getContent();
        $dom = new \DOMDocument;
        $previous = libxml_use_internal_errors(true);
        $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
        libxml_clear_errors();
        libxml_use_internal_errors($previous);
        $xpath = new \DOMXPath($dom);
        $options = $xpath->query('//label[contains(concat(" ", normalize-space(@class), " "), " permission-option ")]');
        self::assertGreaterThan(10, $options->length);
        foreach ($options as $option) {
            $labels = $xpath->query('.//span[contains(concat(" ", normalize-space(@class), " "), " permission-label ")]', $option);
            self::assertSame(1, $labels->length);
            self::assertStringStartsWith('Deny ', trim($labels->item(0)->textContent));
            $checkbox = $xpath->query('.//input[@name="denied_permissions[]"]', $option)->item(0);
            self::assertStringStartsWith('Deny ', $checkbox->getAttribute('aria-label'));
        }
        foreach (['name', 'email', 'role', 'target_scope_mode'] as $field) {
            self::assertSame(0, (int) $xpath->evaluate('count(//*[@id="'.$field.'"]/ancestor::details)'));
        }
        self::assertSame(1, (int) $xpath->evaluate('count(//input[@name="denied_permissions[]"]/ancestor::details/summary[contains(., "checked means blocked")])'));
        self::assertSame(3, (int) $xpath->evaluate('count(//input[@name="denied_permissions[]"][@checked][starts-with(@value,"ssh.")])'));
        self::assertSame(0, (int) $xpath->evaluate('count(//input[@name="denied_permissions[]"][@value="dashboard.view"][@checked])'));
    }

    public function test_access_collections_share_native_selection_controls_and_context_navigation(): void
    {
        $this->actingAs($this->owner());
        $group = TargetGroup::query()->create(['name' => 'UI group']);
        $user = User::query()->create([
            'name' => 'UI selected user', 'email' => 'ui-access@example.test', 'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Viewer, 'target_scope_mode' => TargetScopeMode::Selected,
            'access_enabled' => true,
        ]);
        foreach ([
            ['/admin/target-groups/'.$group->id.'/targets', 'group-targets', (string) $group->id],
            ['/admin/users/'.$user->id.'/groups', 'user-groups', (string) $user->id],
        ] as [$url, $context, $subject]) {
            $html = $this->get($url)->assertOk()->getContent();
            $dom = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
            $xpath = new \DOMXPath($dom);
            self::assertSame(1, (int) $xpath->evaluate('count(//form[@data-access-selection][@method="post"])'));
            self::assertSame(route('admin.access-batches.selection', ['context' => $context, 'subject' => $subject]), $xpath->evaluate('string(//form[@data-access-selection]/@action)'));
            self::assertSame(1, (int) $xpath->evaluate('count(//form[@data-access-selection]/input[@name="_token"])'));
            self::assertSame(0, (int) $xpath->evaluate('count(//form[@data-access-selection]//input[@type="password"])'));
            self::assertSame(1, (int) $xpath->evaluate('count(//button[@data-select-page][@type="submit"][@name="action"][@value="select-page"])'));
            self::assertSame(1, (int) $xpath->evaluate('count(//nav[contains(concat(" ",normalize-space(@class)," ")," section-nav ")]/a[@aria-current="page"])'));
            self::assertSame(1, (int) $xpath->evaluate('count(//*[@data-selection-count][@role="status"][@aria-live="polite"])'));
        }
        $css = (string) file_get_contents(public_path('css/admin.css'));
        self::assertStringContainsString('.selection-toolbar {', $css);
        self::assertStringContainsString('.access-item-identity {', $css);
    }

    public function test_access_selection_and_review_keep_readable_identities_inside_named_keyboard_scroll_regions(): void
    {
        $this->actingAs($this->owner());
        $group = TargetGroup::query()->create(['name' => 'Production member group']);
        $user = User::query()->create([
            'name' => 'Fixture member', 'email' => 'fixture-member@example.test', 'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Viewer, 'target_scope_mode' => TargetScopeMode::Selected,
            'access_enabled' => true,
        ]);
        $target = Target::query()->create([
            'target_id' => 'fixture-member-'.str_repeat('a', 49),
            'display_name' => 'Fixture member Target', 'connector_type' => 'wp_ai_bridge',
        ]);
        foreach ([
            ['group-targets', (string) $group->id, (string) $target->id, '/admin/target-groups/'.$group->id.'/targets', $target->display_name],
            ['group-users', (string) $group->id, (string) $user->id, '/admin/target-groups/'.$group->id.'/users', $user->name],
            ['user-groups', (string) $user->id, (string) $group->id, '/admin/users/'.$user->id.'/groups', $group->name],
            ['user-targets', (string) $user->id, (string) $target->id, '/admin/users/'.$user->id.'/targets', $target->display_name],
        ] as [$context, $subject, $item, $url, $label]) {
            $intent = $context === 'user-targets' ? 'allow' : 'add';
            $collection = $this->get($url.'?membership=available&intent='.$intent)->assertOk()->getContent();
            $review = $this->post(route('admin.access-batches.selection', compact('context', 'subject')), [
                'page_ids' => [$item], 'selected_ids' => [$item], 'selectable_ids' => [$item],
                'membership' => 'available', 'shown_membership' => 'available',
                'intent' => $intent, 'shown_intent' => $intent, 'action' => 'review',
            ])->assertRedirect()->assertSessionHasNoErrors();
            $reviewHtml = $this->get($review->headers->get('Location'))->assertOk()->getContent();
            foreach ([$collection, $reviewHtml] as $html) {
                $dom = new \DOMDocument;
                $previous = libxml_use_internal_errors(true);
                $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
                libxml_clear_errors();
                libxml_use_internal_errors($previous);
                $xpath = new \DOMXPath($dom);
                $region = '//div[contains(concat(" ",normalize-space(@class)," ")," table-wrap ")][@tabindex="0"][@role="region"][@aria-describedby="access-table-scroll-help"]';
                self::assertSame(1, (int) $xpath->evaluate('count('.$region.'[string-length(@aria-label)>0]/table[not(@role)])'));
                self::assertGreaterThanOrEqual(3, (int) $xpath->evaluate('count('.$region.'/table/thead/tr/th[@scope="col"])'));
                self::assertSame(1, (int) $xpath->evaluate('count(//*[@id="access-table-scroll-help"][contains(.,"Scroll horizontally")])'));
                self::assertSame(1, (int) $xpath->evaluate('count('.$region.'/preceding-sibling::*[1][self::p[@id="access-table-scroll-help"]])'));
                self::assertSame(0, (int) $xpath->evaluate('count('.$region.'/parent::*[contains(concat(" ",normalize-space(@class)," ")," form-stack ") or contains(concat(" ",normalize-space(@class)," ")," form-grid ")])'));
                self::assertSame(1, (int) $xpath->evaluate('count('.$region.'//td[@class="access-item-identity"]/strong[text()="'.$label.'"])'));
                self::assertSame(0, (int) $xpath->evaluate('count('.$region.'/table//*[@role])'));
            }
        }
        $css = (string) file_get_contents(public_path('css/admin.css'));
        self::assertSame(1, preg_match('/\.access-item-identity\s*\{([^}]+)\}/s', $css, $identity));
        self::assertStringContainsString('min-inline-size: 12rem;', $identity[1]);
        self::assertStringContainsString('overflow-wrap: anywhere;', $identity[1]);
        self::assertSame(1, preg_match('/\.table-wrap\s*\{([^}]+)\}/s', $css, $wrapper));
        self::assertStringContainsString('overflow-x: auto;', $wrapper[1]);
        self::assertSame(1, preg_match('/\.field-help \+ \.table-wrap\[tabindex="0"\]\s*\{([^}]+)\}/s', $css, $helperGap));
        self::assertStringContainsString('margin-block-start: 0.75rem;', $helperGap[1]);
        self::assertSame(1, preg_match('/\.table-wrap\[tabindex="0"\]:focus-visible\s*\{([^}]+)\}/s', $css, $focus));
        self::assertStringContainsString('outline: 3px solid var(--ui-focus);', $focus[1]);
    }

    public function test_section_heading_spacing_contract_covers_native_forms_feedback_and_shared_siblings(): void
    {
        $css = (string) file_get_contents(public_path('css/admin.css'));
        self::assertSame(1, preg_match('/\\.section-heading \\+ :is\\(form, \\.alert\\),\\s*\\.section-heading \\+ \\.alert \\+ form\\s*\\{([^}]+)\\}/s', $css, $rule));
        self::assertStringContainsString('margin-block-start: var(--ui-panel-stack-gap);', $rule[1]);
        $xpathFor = static function (string $html): \DOMXPath {
            $dom = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $dom->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);

            return new \DOMXPath($dom);
        };
        $this->actingAs($this->owner());
        $group = TargetGroup::query()->create(['name' => 'Heading form spacing']);
        $user = User::query()->create([
            'name' => 'Heading sibling', 'email' => 'heading-sibling@example.test', 'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Viewer, 'target_scope_mode' => TargetScopeMode::Selected,
        ]);
        foreach ([
            '/admin/target-groups/'.$group->id.'/targets?membership=available&intent=add',
            '/admin/users/'.$user->id.'/targets?membership=available&intent=allow',
        ] as $url) {
            $response = $this->get($url)->assertOk();
            if (str_starts_with($url, '/admin/users/')) {
                $response->assertSee('Existing role, global, group and individual restrictions remain in effect.');
            }
            $xpath = $xpathFor($response->getContent());
            self::assertSame(1, (int) $xpath->evaluate('count(//section[@aria-labelledby="access-members-title"]/div[contains(concat(" ",normalize-space(@class)," ")," section-heading ")]/following-sibling::*[1][self::form])'));
        }
        $errors = (new ViewErrorBag)->put('default', new MessageBag(['selection' => 'Review the changed selection.']));
        $groupPage = $this->get('/admin/target-groups/'.$group->id.'/targets?membership=available&intent=add')->assertOk();
        $xpath = $xpathFor(view('admin.access-batches.index', [
            ...$groupPage->original->getData(), 'errors' => $errors,
        ])->render());
        self::assertSame(1, (int) $xpath->evaluate('count(//section[@aria-labelledby="access-members-title"]/div[contains(concat(" ",normalize-space(@class)," ")," section-heading ")]/following-sibling::*[1][self::div[contains(concat(" ",normalize-space(@class)," ")," alert ")]]/following-sibling::*[1][self::form])'));
        Target::query()->create([
            'target_id' => 'heading-table-sibling', 'display_name' => 'Heading table sibling',
            'connector_type' => 'wp_ai_bridge', 'connection_state' => 'error',
        ]);
        $xpath = $xpathFor($this->withSession(['errors' => new ViewErrorBag])->get('/admin')->assertOk()->getContent());
        self::assertSame(1, (int) $xpath->evaluate('count(//section[@aria-labelledby="needs-review-title"]/div[contains(concat(" ",normalize-space(@class)," ")," section-heading ")]/following-sibling::*[1][contains(concat(" ",normalize-space(@class)," ")," table-wrap ")])'));
    }

    public function test_shared_operation_feedback_has_one_accessible_shell_across_admin_sections(): void
    {
        $this->actingAs($this->owner());

        foreach (['/admin/targets', '/admin/users', '/admin/target-groups', '/admin/operations'] as $url) {
            $html = $this->withSession(['status' => 'The fixture operation was saved.'])
                ->get($url)->assertOk()
                ->assertSee('The fixture operation was saved.')
                ->getContent();

            $document = new \DOMDocument;
            $previous = libxml_use_internal_errors(true);
            $document->loadHTML($html, LIBXML_NOERROR | LIBXML_NOWARNING | LIBXML_NONET);
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
            $xpath = new \DOMXPath($document);
            self::assertSame(1, (int) $xpath->evaluate('count(//main[@id="main-content"]/*[@id="admin-feedback"][@role="group"][@tabindex="-1"][@autofocus])'), $url);
            self::assertSame(1, (int) $xpath->evaluate('count(//*[@id="admin-feedback"]/div[@role="status"])'), $url);
            self::assertSame(0, (int) $xpath->evaluate('count(//*[@id="admin-feedback"]//div[@role="alert"])'), $url);
        }

        $css = (string) file_get_contents(public_path('css/admin.css'));
        self::assertStringContainsString('.admin-feedback {', $css);
        self::assertStringContainsString('[data-admin-feedback]:focus {', $css);
    }

    public function test_user_create_and_edit_rejections_expose_shared_unsaved_alert(): void
    {
        $owner = $this->owner();
        $this->actingAs($owner);

        session()->flashInput(['name' => 'Unsaved creation']);
        $create = $this->get('/admin/users/create')->assertOk()
            ->assertSee('User was not created.')
            ->assertSee('data-user-save-failed', false)
            ->getContent();

        session()->flashInput(['name' => 'Unsaved modification']);
        $edit = $this->get('/admin/users/'.$owner->id.'/edit')->assertOk()
            ->assertSee('User changes were not saved.')
            ->assertSee('data-user-save-failed', false)
            ->getContent();

        foreach ([$create, $edit] as $html) {
            $dom = new \DOMDocument;
            $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
            $xpath = new \DOMXPath($dom);
            self::assertSame(1, $xpath->query('//*[@data-user-save-failed and @role="alert"]')->length);
            self::assertSame(1, $xpath->query('//*[@data-user-save-failed]/following-sibling::section[1]/form')->length);
        }

        // Manually flashed input does not expire in the same way as a
        // post/redirect request in this test harness.
        session()->forget('_old_input');
        $fresh = $this->get('/admin/users/'.$owner->id.'/edit')->assertOk()->getContent();
        self::assertStringNotContainsString('data-user-save-failed', $fresh);
    }

    public function test_role_filter_is_opt_in_and_sibling_group_restrictions_remain_unfiltered(): void
    {
        $owner = $this->owner();
        $this->actingAs($owner);
        $user = User::query()->create([
            'name' => 'Role-filter operator', 'email' => 'role-filter@example.test',
            'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::Selected->value,
        ]);
        $userHtml = $this->get('/admin/users/'.$user->id.'/edit')->assertOk()->getContent();
        self::assertStringContainsString('data-user-role-restrictions', $userHtml);
        self::assertStringContainsString('data-user-role-summary', $userHtml);
        self::assertStringContainsString('Already unavailable in this Role', $userHtml);
        self::assertStringContainsString('new users default DENY', $userHtml);
        self::assertStringContainsString('Owner-gated', $userHtml);
        self::assertStringContainsString('data-user-role-ssh-choice', $userHtml);
        self::assertStringContainsString('data-user-role-choice', $userHtml);
        self::assertStringContainsString('data-user-role-unavailable-item', $userHtml);
        $groupHtml = $this->get('/admin/target-groups/create')->assertOk()->getContent();
        self::assertStringNotContainsString('data-user-role-restrictions', $groupHtml);
        self::assertStringNotContainsString('data-user-role-choice', $groupHtml);
        self::assertStringContainsString('name="denied_permissions[]"', $groupHtml);

        $js = file_get_contents(public_path('js/admin-forms.js'));
        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($js);
        self::assertIsString($css);
        self::assertStringContainsString('initUserRoleRestrictions(root)', $js);
        self::assertStringContainsString('[data-user-role-choice][hidden]', $css);
        self::assertStringContainsString('[data-user-role-ssh-review][hidden]', $css);
        // The same shared section gap applies in User and Group/Target forms.
        self::assertMatchesRegularExpression(
            '/\\.permission-category \\+ \\.permission-category \\{[^}]*margin-block-start: var\\(--ui-panel-stack-gap\\);[^}]*border-block-start:/s',
            $css,
        );
        self::assertMatchesRegularExpression(
            '/\\.permission-category ~ \\.permission-category-collapsible \\{[^}]*margin-block-start: var\\(--ui-panel-stack-gap\\);/s',
            $css,
        );
        self::assertStringNotContainsString('data-user-role-ssh-choice', $groupHtml);
    }

    public function test_user_edit_deny_choice_copy_is_draft_scoped_and_accessibly_linked(): void
    {
        $owner = $this->owner();
        $operator = User::query()->create([
            'name' => 'Operator',
            'email' => 'operator-'.uniqid().'@example.test',
            'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Operator->value,
            'target_scope_mode' => TargetScopeMode::Selected->value,
            'access_enabled' => true,
        ]);

        $html = $this->actingAs($owner)
            ->get('/admin/users/'.$operator->getKey().'/edit')
            ->assertOk()
            ->assertSee('Current form choice: Deny globally')
            ->assertSee('Current form choice: No global Deny')
            ->getContent();

        self::assertStringContainsString('data-global-deny-choice="denied"', $html);
        self::assertStringContainsString('data-global-deny-choice="not-denied"', $html);
        self::assertMatchesRegularExpression(
            '/<input[^>]*value="activity\\.view"[^>]*aria-describedby="[^"]*permission-activity-view-choice[^"]*"/s',
            $html,
        );
        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertStringContainsString('input:checked ~ .permission-copy [data-global-deny-choice="not-denied"]', $css);
        self::assertStringContainsString('input:not(:checked) ~ .permission-copy [data-global-deny-choice="denied"]', $css);
    }

    public function test_generic_mcp_enrollment_reuses_the_target_form_and_write_only_token(): void
    {
        $html = $this->actingAs($this->owner())->get('/admin/targets/create?connector_type=generic_mcp')
            ->assertOk()->assertSee('Generic MCP')->assertSee('Bearer token')
            ->getContent();
        $dom = new \DOMDocument;
        $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        $xpath = new \DOMXPath($dom);
        self::assertSame(1, (int) $xpath->evaluate('count(//select[@name="mcp_auth_mode"]/option[@value="none"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//input[@name="mcp_bearer_token"][@type="password"][not(@value)])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//input[@name="mcp_endpoint_url"])'));
        $css = file_get_contents(public_path('css/admin.css'));
        self::assertIsString($css);
        self::assertSame(4, (int) $xpath->evaluate('count(//select[@name="mcp_transport"]/option)'));
        self::assertSame(1, (int) $xpath->evaluate('count(//select[@name="mcp_ssh_target"])'));
        self::assertSame(1, (int) $xpath->evaluate('count(//input[@name="mcp_remote_socket"])'));
        self::assertStringContainsString('[data-mcp-modes][hidden]', $css);
        self::assertStringContainsString('[data-mcp-unix-socket][hidden]', $css);
        self::assertStringContainsString('[data-generic-mcp-token][hidden]', $css);
        self::assertStringContainsString('[data-generic-mcp-enrollment-password][hidden]', $css);
    }

    public function test_created_token_has_a_single_readonly_copy_control(): void
    {
        $this->withViewErrors([])->view('admin.token-created', ['label' => 'Desktop', 'reference' => 'abc123', 'bearer' => 'fixture', 'expiresAt' => '2030-01-01 12:00:00 UTC'])
            ->assertSee('Desktop')->assertSee('2030-01-01 12:00:00 UTC')->assertSee('<input id="bearer" type="text" readonly', false)
            ->assertSee('data-copy-token')->assertSee('data-copy-status-for="bearer"', false)->assertDontSee('<textarea', false);
    }

    public function test_connection_personal_token_controls_follow_ai_access(): void
    {
        $user = $this->owner();
        $user->update(['ai_access_enabled' => true]);
        $this->actingAs($user)->get('/admin/connection')->assertOk()->assertSee('Personal MCP tokens')->assertSee('for="lifetime"', false)->assertSeeInOrder(['3 hours', '1 day', '3 days', '7 days', '1 month', '3 months', '6 months', '1 year', 'Never'])->assertDontSee('datetime-local')->assertSee('data-admin-requires-intent', false)->assertSee('Create token');
        $user->update(['ai_access_enabled' => false]);
        $this->get('/admin/connection')->assertOk()->assertDontSee('Create token');
    }

    private function owner(): User
    {
        return User::query()->create([
            'name' => 'Gateway Owner',
            'email' => 'owner-'.uniqid().'@example.test',
            'password' => 'CorrectHorse!234',
            'role' => GatewayRole::Owner->value,
            'target_scope_mode' => TargetScopeMode::All->value,
            'access_enabled' => true,
        ]);
    }
}
