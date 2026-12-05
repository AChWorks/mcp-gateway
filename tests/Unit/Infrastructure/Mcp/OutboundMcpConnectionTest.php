<?php

namespace Tests\Unit\Infrastructure\Mcp;

use App\Infrastructure\Mcp\OutboundMcpConnection;
use Mcp\Schema\Enum\ProtocolVersion;
use PHPUnit\Framework\TestCase;

final class OutboundMcpConnectionTest extends TestCase
{
    public function test_projection_omits_secret_member_names_without_overwriting_safe_members_or_losing_shapes(): void
    {
        $connection = new OutboundMcpConnection('https://peer.example.test/mcp', 'Bearer 123', 'fixture',
            protocol: ProtocolVersion::V2025_11_25, sessionId: 'fixture-session');
        $wire = json_decode('{"123":"hidden","[redacted]":"kept","fixture-session-key":1,"safe":{},"list":["fixture-session","Bearer 123",[]]}', false, 512, JSON_THROW_ON_ERROR);
        $projected = $connection->projectSecrets($wire);
        self::assertSame(2, $projected['omitted_members']);
        self::assertSame(2, $projected['redacted_values']);
        self::assertSame('{"[redacted]":"kept","safe":{},"list":["[redacted]","[redacted]",[]]}', json_encode($projected['value'], JSON_THROW_ON_ERROR));
        self::assertSame('{"123":"hidden","[redacted]":"kept","fixture-session-key":1,"safe":{},"list":["fixture-session","Bearer 123",[]]}', json_encode($wire, JSON_THROW_ON_ERROR));
        // Known WordPress consumers retain their existing projection behavior.
        self::assertSame(['text' => '[redacted]', 'empty' => []], $connection->redactSecrets((object) ['text' => 'Bearer 123', 'empty' => (object) []]));
    }

    public function test_owned_result_reuses_only_secret_free_graph_and_default_remains_independent(): void
    {
        $wire = json_decode('{"nested":{"value":"ordinary","echo":"fixture-secret","session":"fixture-session","extra":"fixture-extra"},"0":{},"list":[]}', false, 512, JSON_THROW_ON_ERROR);
        $noAuth = new OutboundMcpConnection('https://peer.example.test/mcp', null, 'fixture');
        $copy = $noAuth->projectSecrets($wire);
        self::assertNotSame($wire, $copy['value']);
        self::assertNotSame($wire->nested, $copy['value']->nested);
        $copy['value']->nested->value = 'changed';
        self::assertSame('ordinary', $wire->nested->value);
        self::assertSame(['value' => $wire, 'redacted_values' => 0, 'omitted_members' => 0],
            $noAuth->projectSecrets($wire, reuseSecretFreeValue: true));

        foreach ([
            new OutboundMcpConnection('https://peer.example.test/mcp', 'Bearer fixture-secret', 'fixture'),
            new OutboundMcpConnection('https://peer.example.test/mcp', null, 'fixture', sessionId: 'fixture-session'),
            new OutboundMcpConnection('https://peer.example.test/mcp', null, 'fixture', extraSecrets: ['fixture-extra']),
        ] as $connection) {
            $default = $connection->projectSecrets($wire);
            $owned = $connection->projectSecrets($wire, reuseSecretFreeValue: true);
            self::assertNotSame($wire, $owned['value']);
            self::assertNotSame($wire->nested, $owned['value']->nested);
            self::assertSame(1, $owned['redacted_values']);
            self::assertSame(json_encode($default, JSON_THROW_ON_ERROR), json_encode($owned, JSON_THROW_ON_ERROR));
        }
    }

    public function test_projection_counts_matches_even_when_replacement_marker_is_identical(): void
    {
        $connection = new OutboundMcpConnection('https://peer.example.test/mcp', null, 'fixture', sessionId: '[redacted]');
        $projected = $connection->projectSecrets('[redacted]');
        self::assertSame(1, $projected['redacted_values']);
        self::assertSame('[redacted]', $projected['value']);
    }
}
