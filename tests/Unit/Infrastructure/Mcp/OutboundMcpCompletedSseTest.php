<?php

namespace Tests\Unit\Infrastructure\Mcp;

use App\Infrastructure\Http\SafeHttpResponse;
use App\Infrastructure\Mcp\OutboundMcpFailure;
use App\Infrastructure\Mcp\OutboundMcpTransport;
use App\Support\OperationDiagnostics;
use Mcp\Schema\Enum\ProtocolVersion;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

final class OutboundMcpCompletedSseTest extends TestCase
{
    public static function profiles(): array
    {
        return [
            'modern' => [ProtocolVersion::V2026_07_28],
            'legacy' => [ProtocolVersion::V2025_11_25],
        ];
    }

    #[DataProvider('profiles')]
    public function test_completed_sse_retains_raw_json_types_and_matching_response(ProtocolVersion $protocol): void
    {
        $body = ": keepalive\r\n\r\n"
            ."data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\r\n\r\n"
            ."event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\r\n"
            ."data: \"result\":{\"content\":[],\"structuredContent\":{\"emptyObject\":{},\"emptyList\":[],\"nil\":null}}}\r\n\r\n";
        $response = new SafeHttpResponse(200, ['Content-Type' => ['text/event-stream; charset=utf-8']], $body);
        $wire = app(OutboundMcpTransport::class)->decode($response, 7, $protocol, allowCompletedSse: true);
        self::assertSame('{"emptyObject":{},"emptyList":[],"nil":null}', json_encode($wire->result->structuredContent, JSON_THROW_ON_ERROR));
    }

    public static function incompleteOrUnsupported(): array
    {
        $complete = 'data: {"jsonrpc":"2.0","id":7,"result":{}}'."\n\n";

        return [
            'truncated' => [rtrim($complete), 'incomplete_sse_response'],
            'other id' => [str_replace('"id":7', '"id":8', $complete), 'invalid_rpc_envelope'],
            'duplicate' => [$complete.$complete, 'invalid_rpc_envelope'],
            'server request' => ['data: {"jsonrpc":"2.0","id":"server","method":"sampling/createMessage"}'."\n\n".$complete, 'unsupported_response_profile'],
        ];
    }

    #[DataProvider('incompleteOrUnsupported')]
    public function test_ambiguous_or_unsupported_stream_does_not_attest_execution(string $body, string $reason): void
    {
        try {
            app(OutboundMcpTransport::class)->decode(new SafeHttpResponse(200, ['Content-Type' => ['text/event-stream']], $body), 7,
                ProtocolVersion::V2026_07_28, allowCompletedSse: true);
            self::fail('Invalid SSE response accepted.');
        } catch (OutboundMcpFailure $exception) {
            self::assertSame($reason, $exception->reason);
            self::assertSame('unknown', $exception->outcome);
        }
    }

    public function test_decode_reports_native_parser_depth_separately_from_invalid_syntax(): void
    {
        $deep = '{"jsonrpc":"2.0","id":7,"result":{"value":'.str_repeat('[', 80).'0'.str_repeat(']', 80).'}}';
        foreach ([$deep, '{"invalid":'] as $index => $body) {
            foreach ([false, true] as $sse) {
                $response = new SafeHttpResponse(200, ['Content-Type' => [$sse ? 'text/event-stream' : 'application/json']],
                    $sse ? 'data: '.$body."\n\n" : $body);
                try {
                    app(OutboundMcpTransport::class)->decode($response, 7,
                        ProtocolVersion::V2026_07_28, allowCompletedSse: $sse);
                    self::fail('Invalid representation accepted.');
                } catch (OutboundMcpFailure $exception) {
                    self::assertSame('invalid_response_json', $exception->reason);
                    self::assertSame('unknown', $exception->outcome);
                    self::assertSame($index === 0 ? JSON_ERROR_DEPTH : JSON_ERROR_SYNTAX,
                        $exception->details['source_error_code']);
                    self::assertSame($index === 0 ? 64 : null, $exception->details['json_decode_max_depth'] ?? null);
                    self::assertSame($index === 0 ? 'gateway_response' : 'downstream_mcp',
                        $exception->details['failure_origin']);
                    self::assertFalse($exception->details['request_not_sent']);
                    self::assertSame($exception->details['source_error_code'],
                        OperationDiagnostics::safeContext($exception->details)['source_error_code']);
                }
            }
        }
    }

    #[DataProvider('profiles')]
    public function test_observer_receives_only_the_validated_matching_message(ProtocolVersion $protocol): void
    {
        $message = '{"jsonrpc":"2.0","id":7,"result":{"value":9223372036854775809}}';
        $body = "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n"
            .'data: '.$message."\n\n";
        $observed = [];
        $wire = app(OutboundMcpTransport::class)->decode(new SafeHttpResponse(200, ['Content-Type' => ['text/event-stream']], $body), 7, $protocol,
            allowCompletedSse: true, observeMessage: static function (string $json, \stdClass $value) use (&$observed): void {
                $observed[] = [$json, $value];
            });
        self::assertSame([[$message, $wire]], $observed);
    }

    public function test_existing_modern_json_profile_remains_unchanged(): void
    {
        $this->expectException(OutboundMcpFailure::class);
        $this->expectExceptionMessage('Downstream MCP message');

        app(OutboundMcpTransport::class)->decode(new SafeHttpResponse(200, ['Content-Type' => ['text/event-stream']], 'data: {"jsonrpc":"2.0","id":7,"result":{}}'."\n\n"), 7, ProtocolVersion::V2026_07_28);
    }
}
