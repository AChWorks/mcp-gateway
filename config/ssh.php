<?php

return [
    // Fresh installs explicitly set SSH_FILE_TRANSFER_ENABLED=true in their .env.
    // Keep the absent-key fallback OFF for older installations whose private
    // .env files are preserved during upgrades. SSH-only, never WordPress.
    'file_transfer' => [
        'enabled' => (bool) env('SSH_FILE_TRANSFER_ENABLED', false),
        'max_bytes' => (int) env('SSH_FILE_TRANSFER_MAX_BYTES', 8388608),
        'max_seconds' => (int) env('SSH_FILE_TRANSFER_MAX_SECONDS', 30),
    ],
    // Separate total capture policy for each newly admitted Job stream.
    // Read windows remain governed by the existing operational settings.
    'job_output_capture_bytes' => env('SSH_JOB_OUTPUT_CAPTURE_BYTES', 1048576),
    // Standalone verification and ordinary exec only. Existing aggregate
    // operations use their own original remaining deadline instead.
    'setup' => [
        'connect_seconds' => env('SSH_SETUP_CONNECT_TIMEOUT_SECONDS', 5),
        'handshake_seconds' => env('SSH_SETUP_HANDSHAKE_TIMEOUT_SECONDS', 8),
    ],
    'verification' => [
        // Per Target. Values are clamped in SshConnectionAdmission so zero or
        // extreme environment values cannot disable or unbound protection.
        'max_attempts_per_minute' => (int) env('SSH_VERIFY_MAX_ATTEMPTS_PER_MINUTE', 6),
        'decay_seconds' => (int) env('SSH_VERIFY_DECAY_SECONDS', 60),
        'lease_seconds' => (int) env('SSH_VERIFY_LEASE_SECONDS', 30),
    ],
    // Explicit per-Target, per-loopback-port, per-tunnel-identity allowlist
    // configured by the NL operator, not editable through a Target form.
    // JSON object: {"target-id":{"port":22023,"tunnel_identity":"owner-approved-id"}}
    // Missing/invalid/multi-owner allowlists fail closed. No secret in this key.
    'reverse_approved_routes' => (string) env('SSH_REVERSE_APPROVED_ROUTES', ''),
    // Fixed private path provisioned once by an independently authorized
    // host installer. Never interpreted as a per-Target arbitrary file path.
    'managed_reverse' => [
        'authorized_keys_file' => storage_path('app/private/ssh-reverse/authorized_keys'),
        'host_manifest_file' => '/etc/mcp-gateway-reverse/manifest.json',
        'installer_path' => base_path('bin/managed-reverse-target.sh'),
        // Committed digest from the exact installer delivered by the package.
        // The release/distribution process must independently verify this.
        'installer_sha256' => '77b73150580234a60b21356dfee79232bdbcf4f9270cbee6067bf321f5ddecf0',
        // The separately privileged Gateway bootstrap is also release-pinned.
        'gateway_script_sha256' => 'eaf5960e16c27393b08b66afbfcb48d94a77e073dee57f7e3bc5ec8631632f28',
    ],
];
