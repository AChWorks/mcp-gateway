<?php

return [
    // Null means the corresponding legacy policy is still in effect.
    // Fresh installs explicitly select their own values in .env.example.
    'api' => [
        'connect_seconds' => env('GATEWAY_API_CONNECT_TIMEOUT_SECONDS'),
        'request_seconds' => env('GATEWAY_API_REQUEST_TIMEOUT_SECONDS'),
        // Optional deployment-specific encoded query budget; no extra connector ceiling by default.
        'query_max_bytes' => env('GATEWAY_API_QUERY_MAX_BYTES'),
    ],
    'rest_operation' => [
        'connect_seconds' => env('GATEWAY_REST_OPERATION_CONNECT_TIMEOUT_SECONDS'),
        'request_seconds' => env('GATEWAY_REST_OPERATION_REQUEST_TIMEOUT_SECONDS'),
        'aggregate_seconds' => env('GATEWAY_REST_OPERATION_TIMEOUT_SECONDS'),
    ],
];
