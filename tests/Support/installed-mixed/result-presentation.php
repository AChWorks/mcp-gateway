<?php

declare(strict_types=1);

use Mcp\Schema\Content\TextContent;
use Mcp\Schema\Result\CallToolResult;

/** Assert the actual standalone SDK client's two complete, usable views. */
function assertGatewayResultPresentation(CallToolResult $result): void
{
    $text = $result->content[0] ?? null;
    if (count($result->content) !== 1 || ! $text instanceof TextContent || ! is_array($result->structuredContent)) {
        throw new RuntimeException('Gateway operation did not expose both full result representations.');
    }
    $decoded = json_decode($text->text, false, 512, JSON_THROW_ON_ERROR);
    if (json_encode($decoded, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR) !== $text->text
        || json_decode($text->text, true, 512, JSON_THROW_ON_ERROR)
            !== json_decode(json_encode($result->structuredContent, JSON_THROW_ON_ERROR), true, 512, JSON_THROW_ON_ERROR)) {
        // Compare the SDK-decoded view as arrays: the HTTP-wire object/list
        // distinction is independently asserted by the OAuth feature tests.
        throw new RuntimeException('Gateway result representations differ or JSON mirror is not compact.');
    }
}
