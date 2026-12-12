<?php

namespace Tests\Unit\Targets;

use App\Application\Targets\SshOperatorProbes;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class SshOperatorProbesTest extends TestCase
{
    public function test_each_system_section_has_its_own_source_exit_and_partial_state(): void
    {
        $raw = "__GW_SECTION__:uptime\n123.45 678\n__GW_EXIT__:0\n"
            ."__GW_SECTION__:listeners\nss: not found\n__GW_EXIT__:127\n"
            ."__GW_SECTION__:memory\nMemTotal: 1000 kB\n";

        $normal = SshOperatorProbes::parseSystem($raw, false);
        self::assertFalse($normal['complete']);
        self::assertSame('observed', $normal['sections']['uptime']['status']);
        self::assertSame('seconds', $normal['sections']['uptime']['unit']);
        self::assertSame('unsupported', $normal['sections']['listeners']['status']);
        self::assertSame('partial', $normal['sections']['memory']['status']);

        $truncated = SshOperatorProbes::parseSystem($raw, true);
        self::assertTrue($truncated['stdout_truncated']);
        self::assertFalse($truncated['complete']);
    }

    public function test_network_probe_requires_exact_quoted_destination_and_no_arbitrary_udp_success(): void
    {
        $script = SshOperatorProbes::networkScript('http', 'example.com', 8443, 'https', '/health?a=1&b=2', null, 5);
        self::assertStringContainsString("'https://example.com:8443/health?a=1&b=2'", $script);
        self::assertStringContainsString('--max-time 5', $script);
        self::assertStringNotContainsString('--location', $script);

        foreach ([
            fn () => SshOperatorProbes::networkScript('tcp', '-evil.test', 80, 'http', '/', null, 5),
            fn () => SshOperatorProbes::networkScript('udp_dns', '127.0.0.1', 53, 'http', '/', null, 5),
            fn () => SshOperatorProbes::networkScript('http', 'example.com', 80, 'http', '/ok'."\n".'bad', null, 5),
            fn () => SshOperatorProbes::systemScript(['service'], 'ssh.service; touch /tmp/unsafe'),
            fn () => SshOperatorProbes::journalScript(null, 'yesterday; rm -rf /', null, null, null, 10),
        ] as $invalid) {
            try {
                $invalid();
                self::fail('Invalid structured input unexpectedly accepted.');
            } catch (InvalidArgumentException) {
                self::assertTrue(true);
            }
        }

        $sent = self::raw('completed', 0, "sent\n");
        $udp = SshOperatorProbes::parseNetwork('udp_dns', $sent);
        self::assertSame('failed', $udp['status'], 'Sending UDP alone is not a verified DNS reply.');

        $response = self::raw('completed', 0, ";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n");
        $verified = SshOperatorProbes::parseNetwork('udp_dns', $response);
        self::assertSame('passed', $verified['status']);
        self::assertSame('NXDOMAIN', $verified['observed']['dns_response_status']);
        self::assertSame('unknown', SshOperatorProbes::parseNetwork('udp_dns', [
            ...$response, 'stdout_truncated' => true,
        ])['status']);
    }

    public function test_native_unit_names_fit_all_operator_commands_without_rewriting_the_identifier(): void
    {
        $long = 'fixture@'.str_repeat('a', 255 - strlen('fixture@.service')).'.service';
        foreach (['fixture.service',
            substr($long, 0, 192).'.service',
            substr($long, 0, 193).'.service',
            substr($long, 0, 246).'.service',
            $long, 'fixture@daily\x2dbackup.service'] as $service) {
            self::assertTrue(SshOperatorProbes::serviceNameValid($service), $service);
            self::assertStringContainsString('systemctl is-active -- '.escapeshellarg($service),
                SshOperatorProbes::systemScript(['service'], $service));
            self::assertStringContainsString('--unit='.escapeshellarg($service),
                SshOperatorProbes::journalScript($service, null, null, null, null, 3));
        }

        foreach ([$long.'a', '--fixture', 'fixture@daily\x2.service', 'fixture@daily\qbackup.service',
            'fixture@daily*.service', "fixture\n.service"] as $invalid) {
            self::assertFalse(SshOperatorProbes::serviceNameValid($invalid), $invalid);
        }
    }

    public function test_journal_reports_existing_capture_counters_without_claiming_total_history(): void
    {
        $raw = self::raw('completed', 0, '{"__CURSOR":"s=one","MESSAGE":"first"}'."\n");
        $evidence = [
            'stdout_bytes' => strlen($raw['stdout']),
            'stdout_total_bytes' => strlen($raw['stdout']) + 1000,
            'stdout_truncated' => true,
            'stderr_bytes' => 0,
            'stderr_total_bytes' => 0,
            'stderr_truncated' => false,
        ];
        $page = SshOperatorProbes::parseJournal([...$raw, ...$evidence]);
        self::assertEquals($evidence, $page['capture'] ?? null);
        self::assertFalse($page['capture_complete']);
        self::assertTrue($page['projection']['complete']);
        self::assertSame('s=one', $page['next_cursor']);
        self::assertSame('captured_page', $page['completeness_scope']);
        $unknown = SshOperatorProbes::parseJournal([...$raw, ...$evidence, 'status' => 'outcome_unknown']);
        self::assertEquals($evidence, $unknown['capture']);
        self::assertFalse($unknown['capture_complete']);
        self::assertSame('unknown', $unknown['status']);
        $withoutCounters = SshOperatorProbes::parseJournal($raw);
        self::assertArrayNotHasKey('stdout_total_bytes', $withoutCounters['capture']);
        self::assertArrayNotHasKey('stderr_total_bytes', $withoutCounters['capture']);
    }

    public function test_journal_cursor_and_timestamp_are_source_based_not_invented(): void
    {
        $raw = self::raw('completed', 0, '{"__CURSOR":"s=one","__REALTIME_TIMESTAMP":"1763770000123456","MESSAGE":"a","PRIORITY":"5","_SYSTEMD_UNIT":"demo.service"}'."\n"
            .'{"__CURSOR":"s=two","__REALTIME_TIMESTAMP":"1763770001123456","MESSAGE":"b"}'."\n"
            .'-- cursor: s=two'."\n");
        $journal = SshOperatorProbes::parseJournal($raw);
        self::assertSame('observed', $journal['status']);
        self::assertCount(2, $journal['entries']);
        self::assertSame('s=two', $journal['next_cursor']);
        self::assertStringEndsWith('123456Z', $journal['entries'][0]['timestamp_utc']);
        self::assertSame('demo.service', $journal['entries'][0]['source_unit']);
        self::assertTrue($journal['complete']);

        $unknown = SshOperatorProbes::parseJournal([...$raw, 'status' => 'outcome_unknown']);
        self::assertSame('unknown', $unknown['status']);
        self::assertFalse($unknown['complete']);
    }

    public function test_journal_preserves_recoverable_records_and_never_advances_past_a_projection_gap(): void
    {
        $raw = self::raw('completed', 0,
            '{"__CURSOR":"s=one","MESSAGE":"one"}'."\n"
            .'{"MESSAGE":"cursorless record"}'."\n"
            .'{"__CURSOR":"s=three","MESSAGE":"three"}'."\n");
        $journal = SshOperatorProbes::parseJournal($raw);

        self::assertSame('unknown', $journal['status']);
        self::assertTrue($journal['capture_complete']);
        self::assertFalse($journal['complete']);
        self::assertSame(['complete' => false, 'omitted_records' => 0, 'cursorless_records' => 1, 'source_omitted_field_count' => 0], $journal['projection']);
        self::assertCount(3, $journal['entries']);
        self::assertNull($journal['entries'][1]['cursor']);
        self::assertSame('cursorless record', $journal['entries'][1]['message']);
        self::assertSame('s=three', $journal['entries'][2]['cursor']);
        self::assertSame('s=one', $journal['next_cursor']);
        self::assertTrue($journal['continuation_may_repeat_entries']);

        $invalid = SshOperatorProbes::parseJournal(self::raw('completed', 0,
            '{"broken":'."\n".'{"__CURSOR":"s=two","MESSAGE":"two"}'."\n"));
        self::assertSame('unknown', $invalid['status']);
        self::assertSame(1, $invalid['projection']['omitted_records']);
        self::assertFalse($invalid['complete']);
        self::assertCount(1, $invalid['entries']);
        self::assertNull($invalid['next_cursor']);

        $nonUtf8 = SshOperatorProbes::parseJournal([...$raw, 'stdout_encoding' => 'base64', 'stdout' => base64_encode("\xff")]);
        self::assertFalse($nonUtf8['complete']);
        self::assertFalse($nonUtf8['projection']['complete']);
        self::assertNull($nonUtf8['projection']['omitted_records']);
        self::assertNull($nonUtf8['projection']['source_omitted_field_count']);
        self::assertNull($nonUtf8['next_cursor']);
    }

    public function test_journal_reports_native_field_omissions_without_discarding_available_values(): void
    {
        $raw = self::raw('completed', 0,
            '{"__CURSOR":"s=one","MESSAGE":"first"}'."\n"
            .'{"__CURSOR":"s=two","MESSAGE":null,"PRIORITY":"6"}'."\n"
            .'{"__CURSOR":"s=three","MESSAGE":["available",null,[255,1]],"_SYSTEMD_UNIT":null}'."\n"
            .'{"__CURSOR":"s=four","MESSAGE":[255,2]}'."\n"
            .'{"__CURSOR":"s=five"}'."\n");

        $journal = SshOperatorProbes::parseJournal($raw);

        self::assertSame('unknown', $journal['status']);
        self::assertTrue($journal['capture_complete']);
        self::assertFalse($journal['complete']);
        self::assertFalse($journal['projection']['complete']);
        self::assertSame(0, $journal['projection']['omitted_records']);
        self::assertSame(3, $journal['projection']['source_omitted_field_count']);
        self::assertCount(5, $journal['entries']);
        self::assertSame(['MESSAGE'], $journal['entries'][1]['source_omitted_fields']);
        self::assertSame('6', $journal['entries'][1]['priority']);
        self::assertSame(['_SYSTEMD_UNIT', 'MESSAGE'], $journal['entries'][2]['source_omitted_fields']);
        self::assertSame(['available', null, [255, 1]], $journal['entries'][2]['message']);
        self::assertSame([255, 2], $journal['entries'][3]['message']);
        self::assertArrayNotHasKey('source_omitted_fields', $journal['entries'][3]);
        self::assertArrayNotHasKey('source_omitted_fields', $journal['entries'][4]);
        self::assertSame('s=one', $journal['next_cursor']);
        self::assertTrue($journal['continuation_may_repeat_entries']);
        self::assertSame('native_best_effort', $journal['cursor_continuity']);
    }

    public function test_journal_capture_and_projection_are_distinct_from_history_coverage(): void
    {
        $raw = self::raw('completed', 0, '{"__CURSOR":"s=one","MESSAGE":"one"}'."\n");
        $complete = SshOperatorProbes::parseJournal($raw);
        self::assertTrue($complete['complete']);
        self::assertTrue($complete['capture_complete']);
        self::assertTrue($complete['projection']['complete']);
        self::assertSame('captured_page', $complete['completeness_scope']);
        self::assertSame('native_best_effort', $complete['cursor_continuity']);
        self::assertSame(0, $complete['projection']['source_omitted_field_count']);
        self::assertFalse($complete['continuation_may_repeat_entries']);

        $partial = SshOperatorProbes::parseJournal([...$raw, 'stdout_truncated' => true]);
        self::assertFalse($partial['complete']);
        self::assertFalse($partial['capture_complete']);
        self::assertTrue($partial['projection']['complete']);
        self::assertSame('s=one', $partial['next_cursor']);

        $empty = SshOperatorProbes::parseJournal(self::raw('completed', 0, "-- No entries --\n"));
        self::assertTrue($empty['complete']);
        self::assertSame([], $empty['entries']);
        self::assertNull($empty['next_cursor']);
    }

    /** @return array<string,mixed> */
    private static function raw(string $status, int $exit, string $stdout): array
    {
        return [
            'status' => $status,
            'exit_code' => $exit,
            'stdout' => $stdout,
            'stderr' => '',
            'stdout_encoding' => 'utf-8',
            'stderr_encoding' => 'utf-8',
            'stdout_truncated' => false,
            'stderr_truncated' => false,
        ];
    }
}
