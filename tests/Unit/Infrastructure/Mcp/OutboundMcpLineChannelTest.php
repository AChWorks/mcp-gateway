<?php

namespace Tests\Unit\Infrastructure\Mcp;

use App\Infrastructure\Mcp\ExactMcpArguments;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpLineChannel;
use Mcp\Schema\Enum\ProtocolVersion;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use stdClass;

final class OutboundMcpLineChannelTest extends TestCase
{
    public function test_fragmented_unicode_and_notifications_keep_exact_json_types_and_request_identity(): void
    {
        $output = '{"jsonrpc":"2.0","method":"notifications/progress","params":{}}'."\n"
            .'{"jsonrpc":"2.0","id":"r","result":{"emptyObject":{},"emptyList":[],"nil":null,"text":"\u00e9"}}'."\n";
        $chunks = str_split($output, 7);
        $frames = [];
        $events = [];
        $channel = new OutboundMcpLineChannel(
            static function (string $frame) use (&$frames, &$events): void {
                $events[] = 'write';
                $frames[] = $frame;
            },
            static function () use (&$chunks): ?string {
                return array_shift($chunks);
            },
            1024, hrtime(true) + 2_000_000_000,
        );
        $guard = static function () use (&$events): void {
            $events[] = 'guard';
        };
        self::assertNull($channel->exchange(ProtocolVersion::V2025_11_25, 'notifications/initialized', [], null, $guard));
        $response = $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/call', ['name' => 'echo', 'arguments' => (object) []], 'r', $guard);
        self::assertInstanceOf(stdClass::class, $response);
        self::assertSame('{"emptyObject":{},"emptyList":[],"nil":null,"text":"\u00e9"}', json_encode($response->result, JSON_THROW_ON_ERROR));
        self::assertSame(['guard', 'write', 'guard', 'write'], $events);
        self::assertSame('{"jsonrpc":"2.0","method":"notifications\/initialized"}'."\n", $frames[0]);
        self::assertSame('{"jsonrpc":"2.0","id":"r","method":"tools\/call","params":{"name":"echo","arguments":{}}}'."\n", $frames[1]);
    }

    public function test_modern_wire_reuses_sdk_metadata_and_retains_object_result(): void
    {
        $frames = [];
        $channel = new OutboundMcpLineChannel(
            static function (string $frame) use (&$frames): void {
                $frames[] = $frame;
            },
            static fn (): string => '{"jsonrpc":"2.0","id":1,"result":{}}'."\n",
            1024, hrtime(true) + 2_000_000_000,
        );
        $wire = $channel->exchange(ProtocolVersion::V2026_07_28, 'server/discover', [], 1, static fn () => null);
        self::assertInstanceOf(stdClass::class, $wire);
        self::assertInstanceOf(stdClass::class, $wire->result);
        $request = json_decode($frames[0], false, 64, JSON_THROW_ON_ERROR);
        self::assertSame('2026-07-28', $request->params->_meta->{'io.modelcontextprotocol/protocolVersion'});
        self::assertSame('server/discover', $request->method);
    }

    public function test_observer_receives_exact_matching_line_after_notifications(): void
    {
        $message = '{"jsonrpc":"2.0","id":1,"result":{"value":9223372036854775809}}';
        $data = '{"jsonrpc":"2.0","method":"notifications/progress"}'."\n".$message."\n";
        $chunks = str_split($data, 11);
        $channel = new OutboundMcpLineChannel(static fn () => null,
            static function () use (&$chunks): ?string {
                return array_shift($chunks);
            }, 1024, hrtime(true) + 2_000_000_000);
        $observed = [];
        $wire = $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/list', [], 1, static fn () => null,
            static function (string $json, stdClass $value) use (&$observed): void {
                $observed[] = [$json, $value];
            });
        self::assertSame([[$message, $wire]], $observed);
    }

    public static function exactInputProfiles(): array
    {
        return [[ProtocolVersion::V2026_07_28], [ProtocolVersion::V2025_11_25]];
    }

    #[DataProvider('exactInputProfiles')]
    public function test_validated_exact_application_numbers_remain_in_one_stdio_frame(ProtocolVersion $protocol): void
    {
        $arguments = "{\r\n".'"quantity":9223372036854775809,"decimal":0.123456789012345678901,"escaped":"line\\ntext","list":[]'."\r\n}";
        $parsed = ExactMcpArguments::parse($arguments, 64);
        self::assertNotNull($parsed['exact']);
        self::assertSame([], $parsed['input_projection']);
        $frames = [];
        $channel = new OutboundMcpLineChannel(
            static function (string $frame) use (&$frames): void {
                $frames[] = $frame;
            },
            static fn (): string => '{"jsonrpc":"2.0","id":1,"result":{}}'."\n",
            1024, hrtime(true) + 2_000_000_000,
        );
        $wire = $channel->exchange($protocol, 'tools/call', [
            'name' => 'fixture.read', 'arguments' => $parsed['native'],
        ], 1, static fn () => null, exactArguments: $parsed['exact']);
        self::assertInstanceOf(stdClass::class, $wire);
        self::assertCount(1, $frames);
        self::assertSame(1, substr_count($frames[0], "\n"));
        self::assertStringNotContainsString("\r", $frames[0]);
        self::assertStringContainsString('"arguments":'.str_replace(["\r", "\n"], '', $arguments), $frames[0]);
        $request = json_decode($frames[0], false, 512, JSON_THROW_ON_ERROR);
        self::assertSame('tools/call', $request->method);
        self::assertSame('fixture.read', $request->params->name);
        self::assertSame(1, $request->id);
        if ($protocol->isModern()) {
            self::assertSame('2026-07-28', $request->params->_meta->{'io.modelcontextprotocol/protocolVersion'});
        } else {
            self::assertFalse(property_exists($request->params, '_meta'));
        }
    }

    public function test_exact_input_candidate_is_not_created_for_ordinary_or_ambiguous_objects(): void
    {
        foreach (['{"amount":42,"list":[]}', '{"amount":9223372036854775809,"amount":2}'] as $json) {
            self::assertNull(ExactMcpArguments::parse($json, 64)['exact']);
        }
    }

    public function test_frame_budget_is_per_message_not_per_network_chunk(): void
    {
        $notification = '{"jsonrpc":"2.0","method":"notifications/message"}'."\n";
        $result = '{"jsonrpc":"2.0","id":1,"result":{}}'."\n";
        $channel = new OutboundMcpLineChannel(static fn () => null,
            static fn (): string => $notification.$result,
            max(strlen($notification), strlen($result)) - 1, hrtime(true) + 2_000_000_000);
        $wire = $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/list', [], 1, static fn () => null);
        self::assertInstanceOf(stdClass::class, $wire);
        self::assertInstanceOf(stdClass::class, $wire->result);
    }

    public static function invalidReplies(): array
    {
        return [
            'wrong id type' => [['{"jsonrpc":"2.0","id":"1","result":{}}'."\n"], 'invalid_rpc_envelope'],
            'wrong id' => [['{"jsonrpc":"2.0","id":2,"result":{}}'."\n"], 'invalid_rpc_envelope'],
            'array result' => [['{"jsonrpc":"2.0","id":1,"result":[]}'."\n"], 'invalid_rpc_result'],
            'result and error' => [['{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-1,"message":"error"}}'."\n"], 'invalid_rpc_envelope'],
            'server request' => [['{"jsonrpc":"2.0","id":"server","method":"sampling/createMessage"}'."\n"], 'unsupported_response_profile'],
            'invalid json' => [["not a message\n"], 'invalid_response_json'],
            'incomplete line' => [['{"jsonrpc":"2.0","id":1,"result":{}}'], 'stdio_response_incomplete'],
            'early EOF' => [[], 'stdio_response_incomplete'],
            'oversize unterminated' => [[str_repeat('a', 1025)], 'response_too_large'],
            'oversize terminated' => [[str_repeat('a', 1025)."\n"], 'response_too_large'],
        ];
    }

    /** @param list<string> $chunks */
    #[DataProvider('invalidReplies')]
    public function test_ambiguous_or_incomplete_reply_is_not_execution_confirmation(array $chunks, string $reason): void
    {
        $writes = 0;
        $channel = new OutboundMcpLineChannel(
            static function () use (&$writes): void {
                $writes++;
            },
            static function () use (&$chunks): ?string {
                return array_shift($chunks);
            },
            1024, hrtime(true) + 2_000_000_000,
        );
        try {
            $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/call', [], 1, static fn () => null);
            self::fail('Ambiguous response accepted.');
        } catch (OutboundMcpFailure $exception) {
            self::assertSame($reason, $exception->reason);
            self::assertSame('unknown', $exception->outcome);
            self::assertFalse($exception->details['request_not_sent']);
        }
        self::assertSame(1, $writes);
    }

    public function test_parser_depth_failure_reports_actual_limit_and_preserves_unknown_outcome(): void
    {
        $reply = '{"jsonrpc":"2.0","id":1,"result":{"value":'.str_repeat('[', 80).'0'.str_repeat(']', 80).'}}'."\n";
        $writes = 0;
        $channel = new OutboundMcpLineChannel(
            static function () use (&$writes): void {
                $writes++;
            },
            static fn (): string => $reply,
            1024, hrtime(true) + 2_000_000_000,
        );
        try {
            $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/list', [], 1, static fn () => null);
            self::fail('Parser boundary was not reported.');
        } catch (OutboundMcpFailure $exception) {
            self::assertSame('invalid_response_json', $exception->reason);
            self::assertSame('unknown', $exception->outcome);
            self::assertSame(JSON_ERROR_DEPTH, $exception->details['source_error_code']);
            self::assertSame(64, $exception->details['json_decode_max_depth']);
            self::assertSame('gateway_response', $exception->details['failure_origin']);
            self::assertFalse($exception->details['request_not_sent']);
        }
        self::assertSame(1, $writes);
    }

    public function test_already_buffered_stale_reply_prevents_next_dispatch(): void
    {
        $writes = 0;
        $response = '{"jsonrpc":"2.0","id":1,"result":{}}'."\n";
        $channel = new OutboundMcpLineChannel(
            static function () use (&$writes): void {
                $writes++;
            },
            static fn (): string => $response.$response,
            1024, hrtime(true) + 2_000_000_000,
        );
        self::assertInstanceOf(stdClass::class, $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/list', [], 1, static fn () => null));
        try {
            $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/call', [], 2, static fn () => null);
            self::fail('A known stale reply permitted a new dispatch.');
        } catch (OutboundMcpFailure $exception) {
            self::assertSame('invalid_rpc_envelope', $exception->reason);
            self::assertTrue($exception->details['request_not_sent']);
            self::assertSame('not_executed', $exception->outcome);
        }
        try {
            $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/call', [], 3, static fn () => null);
            self::fail('A retired channel permitted a new dispatch.');
        } catch (OutboundMcpFailure $exception) {
            self::assertSame('stdio_channel_unavailable', $exception->reason);
            self::assertTrue($exception->details['request_not_sent']);
        }
        self::assertSame(1, $writes);
    }

    public function test_rpc_error_is_a_correlated_reply_not_a_successful_result(): void
    {
        $channel = new OutboundMcpLineChannel(static fn () => null,
            static fn (): string => '{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}'."\n",
            1024, hrtime(true) + 2_000_000_000);
        $wire = $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/list', [], 1, static fn () => null);
        self::assertInstanceOf(stdClass::class, $wire);
        self::assertSame(-32601, $wire->error->code);
        self::assertFalse(property_exists($wire, 'result'));
    }

    public function test_guard_and_expired_deadline_prevent_write(): void
    {
        $writes = 0;
        $write = static function () use (&$writes): void {
            $writes++;
        };
        $channel = new OutboundMcpLineChannel($write, static fn () => null, 1024, hrtime(true) + 2_000_000_000);
        try {
            $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/call', [], 1, static function (): void {
                throw new RuntimeException('denied');
            });
            self::fail('Denied operation sent.');
        } catch (RuntimeException $exception) {
            self::assertSame('denied', $exception->getMessage());
        }
        $expired = new OutboundMcpLineChannel($write, static fn () => null, 1024, hrtime(true) - 1);
        try {
            $expired->exchange(ProtocolVersion::V2025_11_25, 'tools/call', [], 1, static fn () => null);
            self::fail('Expired operation sent.');
        } catch (OutboundMcpFailure $exception) {
            self::assertSame('stdio_deadline_exceeded', $exception->reason);
            self::assertTrue($exception->details['request_not_sent']);
            self::assertSame('not_executed', $exception->outcome);
        }
        self::assertSame(0, $writes);
    }

    public function test_io_failures_after_dispatch_are_unknown_not_replayed(): void
    {
        foreach (['write', 'read'] as $failure) {
            $writes = 0;
            $channel = new OutboundMcpLineChannel(
                static function () use (&$writes, $failure): void {
                    $writes++;
                    if ($failure === 'write') {
                        throw new RuntimeException('possibly partial write');
                    }
                },
                static function (): never {
                    throw new RuntimeException('read failed');
                },
                1024, hrtime(true) + 2_000_000_000,
            );
            try {
                $channel->exchange(ProtocolVersion::V2025_11_25, 'tools/call', [], 1, static fn () => null);
                self::fail('Unconfirmed exchange accepted.');
            } catch (OutboundMcpFailure $exception) {
                self::assertSame('stdio_'.$failure.'_failed', $exception->reason);
                self::assertSame('unknown', $exception->outcome);
                self::assertFalse($exception->details['request_not_sent']);
            }
            self::assertSame(1, $writes);
        }
    }
}
