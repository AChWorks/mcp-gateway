<?php

namespace Tests\Feature\Targets;

use App\Application\Mcp\SshCommandMcpToolHandlers;
use App\Application\Mcp\SshOperatorMcpToolHandlers;
use App\Application\Operations\OperationalSettings;
use App\Application\Targets\SshFilePatchService;
use App\Application\Targets\SshFileRuntime;
use App\Application\Targets\SshTargetConnectionException;
use App\Application\Targets\SshTargetRegistration;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Infrastructure\Connectors\SshDirect\SshDialAddressPolicy;
use App\Infrastructure\Connectors\SshDirect\SshFileAdmission;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Models\User;
use Closure;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\RateLimiter;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** Actual OpenSSH, bound to an isolated loopback fixture on the disposable CI runner. */
final class SshOperatorFixtureTest extends TestCase
{
    use RefreshDatabase;

    protected function setUp(): void
    {
        parent::setUp();
        if (getenv('SSH_FIXTURE_ENABLED') !== '1') {
            $this->markTestSkipped('Disposable OpenSSH fixture is not configured.');
        }
        $this->app->bind(SshDialAddressPolicy::class, static fn (): SshDialAddressPolicy => new class implements SshDialAddressPolicy
        {
            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                return ['127.0.0.1'];
            }
        });
    }

    public function test_real_system_network_journal_and_sftp_log_observations_are_truthful(): void
    {
        $owner = $this->owner();
        $target = $this->target();
        $tools = app(SshOperatorMcpToolHandlers::class);
        $id = $target->target_id;
        $home = '/home/'.$this->env('SSH_FIXTURE_USER');
        $log = $home.'/gw-op-log-'.bin2hex(random_bytes(8));
        $message = "entry-one\nسلام gateway\nentry-three\n";

        try {
            $written = app(SshFileRuntime::class)->write($owner, $target, $log, base64_encode($message));
            self::assertSame('completed', $written['status'], json_encode($written));

            $system = $tools->system($owner, $id, ['system', 'uptime', 'load', 'memory', 'service'], 'sshd.service');
            self::assertTrue($system['ok'], json_encode($system));
            self::assertSame('observed', $system['result']['status']);
            self::assertSame('seconds', $system['result']['sections']['uptime']['unit']);
            self::assertNotEmpty($system['result']['sections']['system']['lines']);
            self::assertContains($system['result']['sections']['service']['status'], ['observed', 'failed', 'unsupported']);

            $dns = $tools->network($owner, $id, 'dns', 'localhost');
            self::assertTrue($dns['ok'], json_encode($dns));
            self::assertSame('passed', $dns['result']['status']);
            self::assertNotEmpty($dns['result']['observed']['addresses']);

            $tcp = $tools->network($owner, $id, 'tcp', '127.0.0.1', (int) $this->env('SSH_FIXTURE_PORT_MODERN'));
            self::assertContains($tcp['result']['status'] ?? null, ['passed', 'unsupported']);
            self::assertSame('netcat', $tcp['result']['source']);

            $file = $tools->logs($owner, $id, 'file', path: $log, length: 12);
            self::assertTrue($file['ok'], json_encode($file));
            self::assertSame('sftp_file', $file['result']['source']);
            self::assertSame('file_mtime_only; individual log lines unparsed', $file['result']['source_timestamp_quality']);
            self::assertSame(substr($message, 0, 12), base64_decode($file['result']['data'], true));
            self::assertSame(12, $file['result']['next_offset']);
            $rest = $tools->logs($owner, $id, 'file', path: $log, offset: 12, length: 512);
            self::assertTrue($rest['ok'], json_encode($rest));
            self::assertSame(substr($message, 12), base64_decode($rest['result']['data'], true));
            self::assertTrue($rest['result']['end_of_file']);
            self::assertNull($rest['result']['next_offset']);

            $journal = $tools->logs($owner, $id, source: 'journal', service: 'sshd.service', lines: 3);
            // systemd/journald and non-root access vary by actual remote OS;
            // no false assertion that an empty or denied journal is healthy.
            self::assertContains($journal['result']['status'] ?? null, ['observed', 'failed', 'unsupported', 'unknown']);
            self::assertSame('journald', $journal['result']['source']);
            self::assertSame('UTC from journald microsecond timestamps', $journal['result']['source_timezone']);
            $capture = $journal['result']['capture'];
            foreach (['stdout', 'stderr'] as $stream) {
                self::assertIsInt($capture[$stream.'_bytes']);
                self::assertIsInt($capture[$stream.'_total_bytes']);
                self::assertGreaterThanOrEqual($capture[$stream.'_bytes'], $capture[$stream.'_total_bytes']);
                self::assertSame($capture[$stream.'_total_bytes'] > $capture[$stream.'_bytes'], $capture[$stream.'_truncated']);
            }
            self::assertSame($capture['stdout_truncated'] || $capture['stderr_truncated'], $journal['result']['truncated']);
        } finally {
            $this->command($owner, $target, 'rm -f -- '.escapeshellarg($log));
        }
    }

    public function test_real_service_config_composition_validates_reload_and_independent_health(): void
    {
        $owner = $this->owner();
        $target = $this->target();
        $id = $target->target_id;
        $tools = app(SshOperatorMcpToolHandlers::class);
        $files = app(SshFileRuntime::class);
        $base = '/home/'.$this->env('SSH_FIXTURE_USER').'/gw-op-svc-'.bin2hex(random_bytes(8));
        $config = $base.'.conf';
        $candidate = $base.'.candidate.conf';
        $server = $base.'.py';
        $portFile = $base.'.port';
        $pidFile = $base.'.pid';
        $log = $base.'.log';
        $original = "answer=healthy-v1\n";

        try {
            self::assertSame('completed', $files->write($owner, $target, $config, base64_encode($original))['status']);
            self::assertSame('completed', $files->write($owner, $target, $server, base64_encode($this->serviceScript()))['status']);

            // A real disposable Python HTTP fixture is a service-specific
            // command consumer; it is not a new Gateway daemon/agent.
            $launch = 'setsid python3 -u '.escapeshellarg($server).' '.escapeshellarg($config)
                .' '.escapeshellarg($portFile).' > '.escapeshellarg($log).' 2>&1 < /dev/null'
                .' & echo $! > '.escapeshellarg($pidFile)
                .'; i=0; while [ "$i" -lt 40 ]; do if test -s '.escapeshellarg($portFile)
                .'; then exit 0; fi; i=$((i+1)); sleep 0.1; done; exit 9';
            $started = $this->command($owner, $target, $launch);
            self::assertSame(0, $started['exit_code'], json_encode($started));

            $portOutput = $this->command($owner, $target, 'cat -- '.escapeshellarg($portFile));
            $port = (int) trim($portOutput['stdout']);
            self::assertGreaterThan(1023, $port);
            self::assertLessThanOrEqual(65535, $port);

            $healthBefore = $tools->verify($owner, $id, 'http_status', '200',
                host: '127.0.0.1', port: $port, scheme: 'http', path: '/health');
            self::assertTrue($healthBefore['ok'], json_encode($healthBefore));
            self::assertSame('passed', $healthBefore['result']['status']);

            $preview = $tools->patch($owner, $id, $config, 'healthy-v1', 'healthy-v2');
            self::assertTrue($preview['ok'], json_encode($preview));
            self::assertSame('preview', $preview['result']['status']);
            self::assertFalse($preview['result']['remote_mutation']);
            self::assertStringContainsString('-answer=healthy-v1', $preview['result']['diff']['unified']);
            self::assertStringContainsString('+answer=healthy-v2', $preview['result']['diff']['unified']);
            $sha = $preview['result']['baseline_sha256'];
            self::assertSame(hash('sha256', $original), $sha);

            $stale = $tools->patch($owner, $id, $config, 'healthy-v1', 'healthy-v2',
                apply: true, expectedSha256: str_repeat('0', 64));
            self::assertSame('source_changed', $stale['error']['code']);
            $badOccurrence = $tools->patch($owner, $id, $config, 'missing', 'x');
            self::assertSame('patch_match_not_unique', $badOccurrence['error']['code']);

            // Validate the PROPOSED configuration on an isolated scratch
            // file before publishing any change to the live fixture config.
            $candidateBody = "answer=healthy-v2\n";
            self::assertSame('completed', $files->write(
                $owner, $target, $candidate, base64_encode($candidateBody),
            )['status']);
            $validateCandidate = 'python3 '.escapeshellarg($server).' '
                .escapeshellarg($candidate).' '.escapeshellarg($portFile).' --check';
            self::assertSame(0, $this->command($owner, $target, $validateCandidate)['exit_code']);

            $applied = $tools->patch($owner, $id, $config, 'healthy-v1', 'healthy-v2',
                apply: true, expectedSha256: $sha);
            self::assertTrue($applied['ok'], json_encode($applied));
            self::assertSame('completed', $applied['result']['status']);
            self::assertTrue($applied['result']['owner_and_mode_verified']);
            self::assertTrue($applied['result']['readback_verified']);
            self::assertFalse($applied['result']['syntax_validated']);
            self::assertFalse($applied['result']['service_reloaded']);
            self::assertNull($applied['result']['service_healthy']);

            // Compose explicitly through existing command + patch + verify:
            // VALIDATE exact updated config BEFORE issuing an authorized HUP.
            $validate = 'python3 '.escapeshellarg($server).' '
                .escapeshellarg($config).' '.escapeshellarg($portFile).' --check';
            self::assertSame(0, $this->command($owner, $target, $validate)['exit_code']);

            $reload = $this->command($owner, $target,
                'kill -HUP -- "$(cat '.escapeshellarg($pidFile).')"');
            self::assertSame(0, $reload['exit_code'], json_encode($reload));

            $afterHash = $tools->verify($owner, $id, 'file_sha256', hash('sha256', "answer=healthy-v2\n"), path: $config,
                before: $sha);
            self::assertTrue($afterHash['ok'], json_encode($afterHash));
            self::assertSame('passed', $afterHash['result']['status']);
            $healthAfter = $tools->verify($owner, $id, 'http_status', '200',
                host: '127.0.0.1', port: $port, scheme: 'http', path: '/health', before: '200');
            self::assertTrue($healthAfter['ok'], json_encode($healthAfter));
            $response = $this->command($owner, $target,
                'curl --fail --silent --max-time 5 -- '.escapeshellarg('http://127.0.0.1:'.$port.'/health'));
            self::assertSame('healthy-v2', trim($response['stdout']));
            self::assertSame(0, $response['exit_code']);

            // Reject an invalid scratch candidate BEFORE publishing patch:
            // validator failure must not affect active config or trigger HUP.
            $badPreview = $tools->patch($owner, $id, $config, 'answer=healthy-v2', 'answer=');
            self::assertTrue($badPreview['ok'], json_encode($badPreview));
            self::assertSame('completed', $files->write(
                $owner, $target, $candidate, base64_encode("answer=\n"), true,
            )['status']);
            $validatorFailed = $this->command($owner, $target, $validateCandidate);
            self::assertNotSame(0, $validatorFailed['exit_code']);
            // No apply, no reload. Config SHA stays at the approved generation
            // while the existing healthy service continues serving v2.
            $stillApproved = $tools->verify($owner, $id, 'file_sha256',
                hash('sha256', "answer=healthy-v2\n"), path: $config);
            self::assertTrue($stillApproved['ok'], json_encode($stillApproved));
            $stillHealthy = $this->command($owner, $target,
                'curl --fail --silent --max-time 5 -- '.escapeshellarg('http://127.0.0.1:'.$port.'/health'));
            self::assertSame('healthy-v2', trim($stillHealthy['stdout']));
            self::assertSame(0, $stillHealthy['exit_code']);
        } finally {
            // Only fixture-specific uniquely named files + exact PID created
            // by THIS test. Never stop unrelated system services/processes.
            $cleanup = 'if test -s '.escapeshellarg($pidFile)
                .'; then kill -TERM -- "$(cat '.escapeshellarg($pidFile).')" 2>/dev/null || true; fi; '
                .'rm -f -- '.implode(' ', array_map('escapeshellarg', [
                    $config, $candidate, $server, $portFile, $pidFile, $log,
                ]));
            $this->command($owner, $target, $cleanup);
        }
    }

    private function serviceScript(): string
    {
        return <<<'PY'
import http.server
import signal
import sys

config, port_path = sys.argv[1:3]

def validated():
    with open(config, encoding="utf-8") as f:
        contents = f.read()
    if not contents.startswith("answer=") or contents.count("\n") != 1 or not contents.endswith("\n"):
        raise ValueError("invalid configuration format")
    value = contents[len("answer="):].strip()
    if not value or len(value) > 128:
        raise ValueError("invalid service response")
    return value

value = validated()
if "--check" in sys.argv:
    sys.exit(0)

def reload_config(*_args):
    global value
    value = validated()

signal.signal(signal.SIGHUP, reload_config)

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/health":
            self.send_error(404)
            return
        data = value.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def log_message(self, *_args):
        pass

server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
with open(port_path, "w", encoding="ascii") as f:
    f.write(str(server.server_address[1]))
server.serve_forever()
PY;
    }

    /** @return array<string,mixed> */
    private function command(User $owner, Target $target, string $script): array
    {
        $result = app(SshCommandMcpToolHandlers::class)->run($owner, $target->target_id, $script);
        self::assertTrue($result['ok'], json_encode($result));

        return $result['result'];
    }

    public function test_real_patch_preserves_complete_original_mode_or_rejects_before_publication(): void
    {
        $owner = $this->owner();
        $files = app(SshFileRuntime::class);
        $patches = app(SshFilePatchService::class);
        $home = '/home/'.$this->env('SSH_FIXTURE_USER');
        $successfulSpecialModes = 0;

        // SFTP admission intentionally has a per-Target rate budget. Each
        // filesystem mode is an independent acceptance scenario; give it an
        // isolated disposable Target rather than disabling admission or
        // exhausting one Target with an artificial burst of operations.
        foreach ([0644, 0755, 04755, 02755, 01755] as $mode) {
            $modeText = sprintf('%04o', $mode);
            $target = $this->target(id: 'ssh-operator-mode-'.$modeText);
            $path = $home.'/gw-op-mode-'.$modeText.'-'.bin2hex(random_bytes(8));

            try {
                $original = 'version=before';
                $write = $files->write($owner, $target, $path, base64_encode($original));
                self::assertSame('completed', $write['status'], json_encode($write));
                $setMode = $this->command($owner, $target,
                    'chmod '.escapeshellarg($modeText).' -- '.escapeshellarg($path));
                self::assertSame(0, $setMode['exit_code'], json_encode($setMode));

                $before = $files->readForPatch($owner, $target, $path);
                self::assertSame($modeText, $before['mode']);
                $preview = $patches->patch($owner, $target, $path, 'before', 'after');
                self::assertSame('preview', $preview['status']);
                $published = false;
                try {
                    $apply = $patches->patch($owner, $target, $path, 'before', 'after',
                        apply: true, expectedSha256: $preview['baseline_sha256']);
                    self::assertSame('completed', $apply['status']);
                    self::assertTrue($apply['owner_and_mode_verified']);
                    $published = true;
                    if (($mode & 07000) !== 0) {
                        $successfulSpecialModes++;
                    }
                } catch (SshTargetConnectionException $exception) {
                    self::assertSame('mode_preservation_unsupported', $exception->reason);
                    self::assertFalse($exception->diagnostics['publication_attempted']);
                }

                $after = $files->readForPatch($owner, $target, $path);
                self::assertSame($published ? 'version=after' : $original, $after['content']);
                self::assertSame($before['mode'], $after['mode']);
                self::assertSame($before['uid'], $after['uid']);
                self::assertSame($before['gid'], $after['gid']);
            } finally {
                $this->command($owner, $target, 'rm -f -- '.escapeshellarg($path));
            }
        }

        self::assertGreaterThan(0, $successfulSpecialModes,
            'The disposable OpenSSH fixture should exercise at least one supported special mode.');
    }

    public function test_real_foreign_owner_is_rejected_before_publication_with_explicit_cleanup_evidence(): void
    {
        $owner = $this->owner();
        $normal = $this->target();
        // This disposable fixture runs SFTP as root while authenticating as
        // the fixture user. Its newly staged inode cannot match a user-owned
        // file, so the patch must reject BEFORE a remote rename.
        $elevated = $this->target(
            (int) $this->env('SSH_FIXTURE_PORT_ELEVATED_SFTP'),
            'ssh-operator-elevated',
        );
        $files = app(SshFileRuntime::class);
        $tools = app(SshOperatorMcpToolHandlers::class);
        $path = '/home/'.$this->env('SSH_FIXTURE_USER').'/gw-op-foreign-'.bin2hex(random_bytes(8));
        $original = "identity=original\n";

        try {
            self::assertSame('completed', $files->write($owner, $normal, $path, base64_encode($original))['status']);
            $before = $files->readForPatch($owner, $normal, $path);
            $preview = $tools->patch($owner, $elevated->target_id, $path, 'original', 'changed');
            self::assertTrue($preview['ok'], json_encode($preview));

            $rejected = $tools->patch($owner, $elevated->target_id, $path, 'original', 'changed',
                apply: true, expectedSha256: $preview['result']['baseline_sha256']);
            self::assertFalse($rejected['ok'], json_encode($rejected));
            self::assertSame('owner_preservation_unsupported', $rejected['error']['code']);
            self::assertFalse($rejected['error']['publication_attempted']);
            self::assertTrue($rejected['error']['temporary_cleanup_confirmed'],
                'Disposable prepublication staging should be cleaned and reported separately.');

            $after = $files->readForPatch($owner, $normal, $path);
            self::assertSame($original, $after['content']);
            self::assertSame($before['mode'], $after['mode']);
            self::assertSame($before['uid'], $after['uid']);
            self::assertSame($before['gid'], $after['gid']);

            $activity = DB::table('activity_events')
                ->where('operation', 'ssh-file-patch')->orderByDesc('id')->first();
            self::assertNotNull($activity);
            self::assertSame('failure', $activity->outcome);
            self::assertSame('owner_preservation_unsupported', $activity->error_code);
            self::assertSame($rejected['error']['diagnostic_reference'], $activity->correlation_id);
            $context = json_decode((string) $activity->diagnostic_context, true, flags: JSON_THROW_ON_ERROR);
            self::assertSame('prepublication', $context['failure_stage']);
            self::assertFalse($context['publication_attempted']);
            self::assertTrue($context['temporary_cleanup_confirmed']);
            self::assertFalse($context['effect_unconfirmed']);
        } finally {
            $this->command($owner, $normal, 'rm -f -- '.escapeshellarg($path));
        }
    }

    /** @return array<string,array{int,int,bool}> */
    public static function patchRateCases(): array
    {
        return [
            'default three remaining' => [30, 27, true],
            'default two remaining' => [30, 28, true],
            'default last unit' => [30, 29, true],
            'default exhausted' => [30, 30, false],
            'configured one' => [1, 0, true],
            'configured two last unit' => [2, 1, true],
        ];
    }

    #[DataProvider('patchRateCases')]
    public function test_real_patch_consumes_one_shared_logical_rate_unit(int $limit, int $previous, bool $admitted): void
    {
        $owner = $this->owner();
        $target = $this->patchRateTarget();
        $path = '/tmp/gw-patch-rate-'.bin2hex(random_bytes(12));
        $key = 'ssh-file:'.hash('sha256', (string) $target->getKey()).':rate';
        $files = app(SshFileRuntime::class);
        try {
            self::assertSame('completed', $files->write($owner, $target, $path, base64_encode('value=before'))['status']);
            RateLimiter::clear($key);
            if ($limit !== 30) {
                app(OperationalSettings::class)->save($owner, ['ssh_file_operations_per_minute' => $limit], 0);
            }
            $this->freezeTime();
            for ($i = 0; $i < $previous; $i++) {
                app(SshFileAdmission::class)->run((string) $target->getKey(), static fn () => true);
            }

            $dials = 0;
            $competingDenied = false;
            $this->observePatchDials(function () use (&$dials, &$competingDenied, $files, $owner, $target, $path, $limit, $previous): void {
                $dials++;
                if ($dials === 2 && $previous + 1 === $limit) {
                    // An ordinary call on the same Target does NOT inherit
                    // this patch's internal continuation, even mid-apply.
                    try {
                        $files->stat($owner, $target, $path);
                        self::fail('Ordinary call exceeded its shared rate budget.');
                    } catch (SshTargetConnectionException $exception) {
                        self::assertSame('rate_limited', $exception->reason);
                        $competingDenied = true;
                    }
                }
            });
            try {
                $result = app(SshFilePatchService::class)->patch(
                    $owner, $target, $path, 'before', 'after', true, hash('sha256', 'value=before'),
                );
                self::assertTrue($admitted);
                self::assertSame('completed', $result['status']);
                self::assertTrue($result['readback_verified']);
                self::assertTrue($result['owner_and_mode_verified']);
                self::assertSame(3, $dials);
                self::assertSame($previous + 1, RateLimiter::attempts($key));
                self::assertSame($previous + 1 === $limit, $competingDenied);
            } catch (SshTargetConnectionException $exception) {
                self::assertFalse($admitted, $exception->reason);
                self::assertSame('rate_limited', $exception->reason);
                self::assertTrue($exception->diagnostics['request_not_sent']);
                self::assertSame(0, $dials);
                self::assertSame($previous, RateLimiter::attempts($key));
            }
            self::assertSame($admitted ? 'value=after' : 'value=before',
                $this->command($owner, $target, 'cat -- '.escapeshellarg($path))['stdout']);
        } finally {
            $this->travelBack();
            RateLimiter::clear($key);
            $this->command($owner, $target, 'rm -f -- '.escapeshellarg($path));
        }
    }

    public function test_real_patch_preview_and_apply_each_reserve_and_do_not_leak_continuation(): void
    {
        $owner = $this->owner();
        $target = $this->patchRateTarget();
        $path = '/tmp/gw-patch-preview-'.bin2hex(random_bytes(12));
        $key = 'ssh-file:'.hash('sha256', (string) $target->getKey()).':rate';
        $files = app(SshFileRuntime::class);
        try {
            self::assertSame('completed', $files->write($owner, $target, $path, base64_encode('value=before'))['status']);
            RateLimiter::clear($key);
            app(OperationalSettings::class)->save($owner, ['ssh_file_operations_per_minute' => 2], 0);
            $this->freezeTime();
            $patch = app(SshFilePatchService::class);
            $preview = $patch->patch($owner, $target, $path, 'before', 'after');
            self::assertSame('preview', $preview['status']);
            self::assertFalse($preview['remote_mutation']);
            self::assertSame(1, RateLimiter::attempts($key));
            $apply = $patch->patch($owner, $target, $path, 'before', 'after', true, $preview['baseline_sha256']);
            self::assertSame('completed', $apply['status']);
            self::assertSame(2, RateLimiter::attempts($key));
            // Even a subsequent public write carrying the patch preconditions
            // is still an ordinary separately admitted file operation.
            foreach ([
                fn () => $files->readForPatch($owner, $target, $path),
                fn () => $files->write($owner, $target, $path, base64_encode('value=other'), true,
                    strlen('value=after'), $preview['source_mtime'], preserveOriginalOwner: true,
                    expectedPatchSource: [
                        'sha256' => $apply['published_sha256'],
                        'mode' => $preview['source_mode'],
                        'uid' => $preview['source_uid'],
                        'gid' => $preview['source_gid'],
                    ]),
                fn () => $patch->patch($owner, $target, $path, 'after', 'other'),
            ] as $ordinary) {
                try {
                    $ordinary();
                    self::fail('Continuation escaped its logical patch.');
                } catch (SshTargetConnectionException $exception) {
                    self::assertSame('rate_limited', $exception->reason);
                }
            }
            self::assertSame('value=after', $this->command($owner, $target, 'cat -- '.escapeshellarg($path))['stdout']);
        } finally {
            $this->travelBack();
            RateLimiter::clear($key);
            $this->command($owner, $target, 'rm -f -- '.escapeshellarg($path));
        }
    }

    public static function patchContinuationFailures(): array
    {
        return [
            'pause before publication login' => [2, 'target_paused', 'value=before'],
            'pause before readback login' => [3, 'outcome_unknown', 'value=after'],
        ];
    }

    #[DataProvider('patchContinuationFailures')]
    public function test_real_patch_continuation_rechecks_current_authority(int $pauseAt, string $expected, string $contents): void
    {
        $owner = $this->owner();
        $target = $this->patchRateTarget();
        $path = '/tmp/gw-patch-authority-'.bin2hex(random_bytes(12));
        $key = 'ssh-file:'.hash('sha256', (string) $target->getKey()).':rate';
        try {
            self::assertSame('completed', app(SshFileRuntime::class)->write($owner, $target, $path, base64_encode('value=before'))['status']);
            RateLimiter::clear($key);
            app(OperationalSettings::class)->save($owner, ['ssh_file_operations_per_minute' => 1], 0);
            $dials = 0;
            $this->observePatchDials(function () use (&$dials, $target, $pauseAt): void {
                if (++$dials === $pauseAt) {
                    Target::query()->whereKey($target->getKey())->update(['operations_paused' => true]);
                }
            });
            try {
                $result = app(SshFilePatchService::class)->patch(
                    $owner, $target, $path, 'before', 'after', true, hash('sha256', 'value=before'),
                );
                self::assertSame('outcome_unknown', $expected);
                self::assertSame($expected, $result['status']);
                self::assertFalse($result['complete']);
                self::assertTrue($result['possible_remote_effect']);
                self::assertArrayNotHasKey('readback_verified', $result);
            } catch (SshTargetConnectionException $exception) {
                self::assertSame('target_paused', $expected);
                self::assertSame($expected, $exception->reason);
            }
            self::assertSame($pauseAt, $dials);
            self::assertSame(1, RateLimiter::attempts($key));
            Target::query()->whereKey($target->getKey())->update(['operations_paused' => false]);
            self::assertSame($contents, $this->command($owner, $target, 'cat -- '.escapeshellarg($path))['stdout']);
        } finally {
            Target::query()->whereKey($target->getKey())->update(['operations_paused' => false]);
            RateLimiter::clear($key);
            $this->command($owner, $target, 'rm -f -- '.escapeshellarg($path));
        }
    }

    private function observePatchDials(Closure $observe): void
    {
        $this->app->instance(SshDialAddressPolicy::class, new class($observe) implements SshDialAddressPolicy
        {
            public function __construct(private Closure $observe) {}

            public function approvedDialAddresses(SshRegisteredEndpoint $endpoint, ?int $deadlineNs = null): array
            {
                ($this->observe)();

                return ['127.0.0.1'];
            }
        });
    }

    private function patchRateTarget(): Target
    {
        $hostKey = preg_split('/\s+/', trim((string) file_get_contents($this->env('SSH_FIXTURE_ED25519_HOST_PUB'))));
        $target = app(SshTargetRegistration::class)->register(
            'ssh-patch-rate', 'Disposable patch admission fixture', 'fixture.example.test',
            (int) $this->env('SSH_FIXTURE_PORT_MODERN'), $this->env('SSH_FIXTURE_USER'),
            implode(' ', array_slice($hostKey, 0, 2)), 'private_key',
            (string) file_get_contents($this->env('SSH_FIXTURE_RSA_LOGIN_KEY_PLAIN')), null,
        );
        $target->forceFill(['connection_state' => TargetConnectionState::Connected])->save();

        return $target;
    }

    private function target(?int $port = null, string $id = 'ssh-operator-fixture'): Target
    {
        $target = app(SshTargetRegistration::class)->register(
            $id, 'SSH operator fixture', 'fixture.example.test',
            $port ?? (int) $this->env('SSH_FIXTURE_PORT_MODERN'), $this->env('SSH_FIXTURE_USER'),
            trim((string) file_get_contents($this->env('SSH_FIXTURE_ED25519_HOST_PUB'))),
            'password', $this->env('SSH_FIXTURE_PASSWORD'), null,
        );
        $target->forceFill(['connection_state' => TargetConnectionState::Connected])->save();

        return $target;
    }

    private function owner(): User
    {
        return User::query()->create([
            'name' => 'SSH operator fixture owner',
            'email' => 'ssh-operator-'.uniqid('', true).'@example.test',
            'password' => 'StrongPassword!234',
            'role' => 'owner',
            'target_scope_mode' => 'all',
            'access_enabled' => true,
        ]);
    }

    private function env(string $name): string
    {
        $value = getenv($name);
        self::assertIsString($value, 'Missing SSH fixture variable '.$name);
        self::assertNotSame('', $value);

        return $value;
    }
}
