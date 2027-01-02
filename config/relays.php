<?php

return [
    // The engine sends only a TLS handshake through the candidate.
    'probe_url' => env('GATEWAY_RELAY_PROBE_URL', env('APP_URL')),
];
