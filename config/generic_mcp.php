<?php

return [
    'openssh_binary' => env('GATEWAY_MCP_OPENSSH_BINARY', '/usr/bin/ssh'),
    // Separate from WordPress. Existing shared decoded-body capacity still applies.
    'connect_timeout_seconds' => (int) env('GATEWAY_MCP_CONNECT_TIMEOUT_SECONDS', 5),
    'request_timeout_seconds' => (int) env('GATEWAY_MCP_REQUEST_TIMEOUT_SECONDS', 120),
    'operation_timeout_seconds' => (int) env('GATEWAY_MCP_OPERATION_TIMEOUT_SECONDS', 180),
    'response_max_bytes' => (int) env('GATEWAY_MCP_RESPONSE_MAX_BYTES', 8388608),
];
