<?php

namespace App\Infrastructure\Mcp;

use Mcp\Capability\Registry\ElementReference;
use Mcp\Capability\Registry\ReferenceHandlerInterface;
use Mcp\Capability\Registry\ToolReference;
use Mcp\Schema\Content\TextContent;
use Mcp\Schema\Result\CallToolResult;

/** Compact the JSON text mirror of Gateway operation envelopes, not their data. */
final readonly class GatewayToolResultHandler implements ReferenceHandlerInterface
{
    public function __construct(private ReferenceHandlerInterface $delegate) {}

    public function handle(ElementReference $reference, array $arguments): mixed
    {
        $result = $this->delegate->handle($reference, $arguments);

        // Gateway operation envelopes are JSON objects, valid structured
        // content in every SDK revision. Leave other shapes to the SDK.
        if (! $reference instanceof ToolReference || ! is_array($result) || array_is_list($result)) {
            return $result;
        }

        // Reuse SDK extraction, including its exclusion of native Content.
        // The SDK still owns output-schema validation and error handling.
        $structured = $reference->extractStructuredContent($result);
        if ($structured === null) {
            return $result;
        }

        // Same encoding flags as the SDK except insignificant whitespace.
        // Embedded provider text/raw values remain unchanged.
        $text = json_encode($result, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);

        return new CallToolResult([new TextContent($text)], structuredContent: $structured);
    }
}
