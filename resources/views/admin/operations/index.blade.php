@extends('admin.layout')

@section('title', __('Operational settings'))

@section('content')
@php
    // Presentation groups only. The single authoritative allowlist, bounds,
    // version fence, password check and audit remain in OperationalSettings.
    // A failed submission may arrive after a concurrent save, even when
    // validation or password confirmation rejected it before the version check.
    // Never attach that stale full-form draft to a newer revision.
    $submittedVersion = old('version');
    $draftRevision = is_scalar($submittedVersion)
        ? filter_var($submittedVersion, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]])
        : false;
    $staleDraft = old('values') !== null
        && ($draftRevision === false || $draftRevision !== (int) $state['version']);
    $discardedErrors = $staleDraft ? $errors->getBag('default')->getMessages() : [];
    if ($staleDraft && $draftRevision !== false) {
        // The returned page already contains the latest revision. Replace
        // only the obsolete conflict instruction, not genuine validation errors.
        unset($discardedErrors['version']);
    }
    $groups = [
        [
            'id' => 'wordpress-responses',
            'title' => __('WordPress responses'),
            'description' => __('Set requested response budgets for WordPress Bridge calls. Each buffered response is also subject to the deployment budget of :bytes bytes (GATEWAY_HTTP_BUFFERED_MAX_BYTES). The smaller budget wins; whole-file transfers are independent.', ['bytes' => $bufferedResponseCeilingBytes]),
            'keys' => ['wp_response_kib', 'wp_readonly_response_kib'],
        ],
        [
            'id' => 'wordpress-input',
            'title' => __('WordPress Ability input'),
            'description' => __('Limits the encoded JSON input for one Ability. The whole WP AI Bridge JSON-RPC request must independently fit its downstream setting and hosting limits.'),
            'keys' => ['wp_ability_input_kib'],
        ],
        [
            'id' => 'oauth-dcr',
            'title' => __('OAuth client registration capacity'),
            'description' => __('Maximum active unretired DCR clients. This does not change registration enablement, per-IP limits, or the 15-per-hour successful admission quota.'),
            'keys' => ['dcr_registration_capacity'],
        ],
        [
            'id' => 'wordpress-deadlines',
            'title' => __('WordPress connection deadlines'),
            'description' => __('Bound connection establishment and total request time. The total deadline includes DNS lookup and response processing.'),
            'keys' => ['wp_connect_timeout_seconds', 'wp_request_timeout_seconds'],
        ],
        [
            'id' => 'ssh-transfers',
            'title' => __('SSH whole-file transfer'),
            'description' => __('Limits for the optional authenticated binary transfer plane only. An extended timeout requires suitable PHP, proxy and client deadlines; it does not extend the signed-file download deadline.'),
            'keys' => ['ssh_transfer_max_kib', 'ssh_transfer_max_seconds'],
        ],
        [
            'id' => 'ssh-commands',
            'title' => __('SSH commands'),
            'description' => __('Bound each synchronous SSH command separately from whole-file transfer. Use retained SSH Jobs for longer operations. Timeout includes the remote exec phase, not setup; transport, PHP and proxy limits may be lower. The per-Target command budget counts admitted operations in a 60-second window.'),
            'keys' => ['ssh_command_timeout_seconds', 'ssh_command_max_kib', 'ssh_command_stdout_kib', 'ssh_command_stderr_kib', 'ssh_command_operations_per_minute'],
        ],
        [
            'id' => 'ssh-jobs',
            'title' => __('Detached SSH Jobs'),
            'description' => $sshJobCaptureLimitBytes === null
                ? __('Invalid SSH_JOB_OUTPUT_CAPTURE_BYTES prevents new Jobs. Existing Jobs keep their capture budget; read windows are independent.')
                : __('New Job capture: :bytes bytes per stream (SSH_JOB_OUTPUT_CAPTURE_BYTES). Existing Jobs keep their capture budget; read windows are independent.', ['bytes' => number_format($sshJobCaptureLimitBytes)]),
            'keys' => [
                'ssh_job_max_active_per_user', 'ssh_job_max_runtime_seconds',
                'ssh_job_retention_hours', 'ssh_job_preparing_grace_seconds',
                'ssh_job_reconcile_grace_seconds', 'ssh_job_max_script_kib', 'ssh_job_output_window_kib',
            ],
        ],
        [
            'id' => 'target-batch',
            'title' => __('Target Batch execution'),
            'description' => __('Controls how many previously authorized Target operations may run at once. These limits do not cap registered/selected Targets, change permissions, or start background workers. The smallest applicable active budget wins.'),
            'keys' => [
                'batch_max_parallelism', 'batch_global_active', 'batch_user_active',
                'batch_worker_max_children', 'batch_worker_max_seconds',
            ],
        ],
        [
            'id' => 'ssh-inline',
            'title' => __('SSH SFTP inline windows'),
            'description' => __('Per-call file read/write decoded-byte limits and directory-name aggregate. These do not change SSH whole-file transfer budgets or internal streaming block sizes. The per-Target operation count applies to both inline and whole-file SFTP.'),
            'keys' => ['ssh_file_read_window_kib', 'ssh_file_write_window_kib', 'ssh_file_list_name_kib', 'ssh_file_operations_per_minute'],
        ],
    ];
    $categories = [
        ['title' => __('WordPress'), 'groups' => ['wordpress-responses', 'wordpress-input', 'wordpress-deadlines']],
        ['title' => __('OAuth'), 'groups' => ['oauth-dcr']],
        ['title' => __('SSH commands'), 'groups' => ['ssh-commands']],
        ['title' => __('SSH Jobs'), 'groups' => ['ssh-jobs']],
        ['title' => __('SSH & SFTP transfers'), 'groups' => ['ssh-transfers', 'ssh-inline']],
        ['title' => __('Target Batch'), 'groups' => ['target-batch']],
    ];
    $groups = collect($groups)->keyBy('id');
    $descriptions = [
        'wp_response_kib' => __('Ordinary, OAuth and mutating responses'),
        'wp_readonly_response_kib' => __('Confirmed read-only Ability responses'),
        'wp_ability_input_kib' => __('Maximum encoded Ability input'),
        'dcr_registration_capacity' => __('Active DCR client registrations'),
        'wp_connect_timeout_seconds' => __('Connection establishment'),
        'wp_request_timeout_seconds' => __('Total request deadline'),
        'ssh_transfer_max_kib' => __('Maximum whole-file size'),
        'ssh_transfer_max_seconds' => __('Maximum synchronous transfer time'),
        'ssh_command_operations_per_minute' => __('SSH command operations per Target per minute'),
        'ssh_file_operations_per_minute' => __('SFTP operations per Target per minute'),
        'ssh_command_timeout_seconds' => __('Maximum SSH command execution time'),
        'ssh_command_max_kib' => __('Maximum SSH command input size'),
        'ssh_command_stdout_kib' => __('Maximum captured SSH command stdout (KiB)'),
        'ssh_command_stderr_kib' => __('Maximum captured SSH command stderr (KiB)'),
        'ssh_job_max_active_per_user' => __('Concurrent SSH Jobs admitted per user'),
        'ssh_job_max_runtime_seconds' => __('Maximum remote Job runtime'),
        'ssh_job_retention_hours' => __('Retain terminal Job results'),
        'ssh_job_preparing_grace_seconds' => __('Pre-dispatch crash recovery window'),
        'ssh_job_reconcile_grace_seconds' => __('Post-runtime uncertain admission grace'),
        'ssh_job_max_script_kib' => __('Maximum SSH Job script input (KiB)'),
        'ssh_job_output_window_kib' => __('Maximum SSH Job output read per call (KiB)'),
        'ssh_file_read_window_kib' => __('Maximum inline SFTP read per call (KiB)'),
        'ssh_file_write_window_kib' => __('Maximum inline SFTP write per call (KiB)'),
        'ssh_file_list_name_kib' => __('Maximum directory listing aggregate names (KiB)'),
        'batch_max_parallelism' => __('Concurrent children requested by one Batch'),
        'batch_global_active' => __('Active children across the Gateway'),
        'batch_user_active' => __('Active children across Batches per user'),
        'batch_worker_max_children' => __('Maximum children claimed per worker invocation'),
        'batch_worker_max_seconds' => __('Worker time budget between child operations'),
    ];
@endphp
@if ($staleDraft)
    @section('admin-errors-inline', '1')
    <div id="admin-feedback" class="admin-feedback" data-admin-feedback tabindex="-1" autofocus
        role="group" aria-label="{{ __('Operation feedback') }}">
        <div class="alert alert-error" role="alert">
            <strong>{{ $draftRevision === false
                ? __('The submitted settings revision could not be verified.')
                : __('Operational settings changed while you were editing.') }}</strong>
            <p>{{ __('Your earlier draft was not applied. Current saved settings are shown. Review and re-enter your intended changes, then confirm and save.') }}</p>
            @if ($discardedErrors !== [])
                <p>{{ __('The rejected submission also had these errors:') }}</p>
                <ul>
                    @foreach ($discardedErrors as $key => $messages)
                        <li @if($key === 'current_password') id="current-password-error" @endif>{{ implode(' ', array_unique($messages)) }}</li>
                    @endforeach
                </ul>
            @endif
        </div>
    </div>
@endif
<div class="page-heading">
    <div>
        <div class="eyebrow">{{ __('Gateway operations') }}</div>
        <h1>{{ __('Operational settings') }}</h1>
        <p class="muted reading-width">{{ __('Adjust bounded Gateway behavior without editing environment files. Changes apply to new requests and require Owner password confirmation.') }}</p>
    </div>
</div>

<section class="panel panel-wide" aria-labelledby="outbound-dns-preflight-title">
    <div class="section-heading">
        <h2 id="outbound-dns-preflight-title" tabindex="-1">{{ __('Host readiness') }}</h2>
        @if ($dnsCompatibility['applicable'])
            <span class="badge badge-{{ $dnsCompatibility['ready'] ? 'success' : 'neutral' }}">{{ $dnsCompatibility['ready'] ? __('PHP files accessible') : __('Check PHP file access') }}</span>
        @endif
    </div>
    <p class="field-help">{{ __('Outbound DNS compatibility preflight') }}. {{ __('Read-only diagnostic; not a connection or authentication test.') }}</p>
    @if (! $dnsCompatibility['applicable'])
        <p>{{ __('This Linux-focused file preflight does not apply to the current host. Follow the platform DNS resolver configuration documentation.') }}</p>
    @else
        <details class="target-help-details" @if(!$dnsCompatibility['ready']) open @endif>
            <summary>{{ __('Resolver file details') }}</summary>
            <p>{{ __('The Gateway HTTPS safety policy uses bounded React DNS and the PHP worker must be able to read its system resolver configuration. This check runs inside PHP with its effective filesystem restrictions; it does not send a DNS query or authenticate a provider.') }}</p>
            <dl class="detail-list">
                <dt><code>/etc/resolv.conf</code></dt><dd>{{ $dnsCompatibility['resolv_conf_readable'] ? __('Readable by PHP') : __('Not readable by PHP') }}</dd>
                <dt><code>/etc/hosts</code></dt><dd>{{ $dnsCompatibility['hosts_readable'] ? __('Readable by PHP') : __('Not readable by PHP') }}</dd>
                <dt><code>open_basedir</code></dt><dd>{{ $dnsCompatibility['open_basedir_active'] ? __('Enabled for this PHP worker') : __('Not configured for this PHP worker') }}</dd>
            </dl>
        </details>
        @if (! $dnsCompatibility['ready'])
            <p class="target-recovery-warning">{{ __('If an OpenLiteSpeed LSAPI VHost uses php_admin_value open_basedir, update the effective VHost allowlist through aaPanel to include only the necessary resolver files (and real symlink targets), not the entire filesystem. Retest after PHP worker reload. Do not turn off open_basedir or bypass TLS/SSRF checks.') }}</p>
        @else
            <p class="field-help">{{ __('Readable system files are a prerequisite, not a guarantee of DNS, TLS, outbound network access or provider authentication.') }}</p>
        @endif
    @endif
</section>

<section class="content-stack operations-panel" aria-labelledby="operational-limits-title">
    <form class="operations-form" data-operations-editor method="post" action="{{ route('admin.operations.update') }}">
        @csrf
        @method('PUT')
        <input type="hidden" name="version" value="{{ $state['version'] }}">
        <nav class="section-nav operations-sections" aria-label="{{ __('Operational settings sections') }}">
            <p class="field-help">{{ __('Settings sections') }}</p>
            @foreach ($categories as $category)
                @php
                    $anchor = 'settings-'.$category['groups'][0];
                @endphp
                <a href="#{{ $anchor }}" data-operations-link="{{ $anchor }}">
                    <span>{{ $category['title'] }}</span>
                    <span class="badge badge-neutral" data-operations-change-count data-label="{{ __(':count changes') }}" hidden></span>
                    @if(collect($category['groups'])->flatMap(fn ($id) => $groups[$id]['keys'])->contains(fn ($key) => !$staleDraft && $errors->has('values.'.$key)))
                        <span class="badge badge-danger">{{ __('Review errors') }}</span>
                    @endif
                </a>
            @endforeach
        </nav>
        <div class="content-stack operations-content">
            <div class="panel panel-wide">
                <div class="section-heading operations-heading">
                    <div>
                        <h2 id="operational-limits-title">{{ __('Resource budgets and timeouts') }}</h2>
                        <p class="field-help">{{ __('Review current effective values and source defaults before making changes.') }}</p>
                    </div>
                    <span class="operations-version">{{ __('Settings revision :version', ['version' => $state['version']]) }}</span>
                </div>

                <details class="operations-guidance">
                    <summary>{{ __('How these limits interact') }}</summary>
                    <ul>
                        <li>{{ __('WordPress responses count the decoded JSON-RPC envelope, including metadata. Confirmed read-only calls can use their separate higher limit; the independent deployment-wide buffered response budget still applies.') }}</li>
                        <li>{{ __('The overall WordPress timeout must be at least the connection timeout. The existing OAuth refresh/recovery window cannot be extended by these settings.') }}</li>
                        <li>{{ __('SSH whole-file limits are independent of Owner-selected inline SFTP read/write windows, 64 KiB temporary streaming blocks, and WordPress transfer limits. The binary sidecar must be independently enabled and authorized.') }}</li>
                        <li>{{ __('SSH Job concurrency counts only live admission leases, not retained historical records. Remote systemd runtime and metadata retention are independent. A stale or ambiguous Job is never automatically replayed; remote uncertainty remains visible after its admission lease ends.') }}</li>
                        <li>{{ __('Unverifiable orphaned Job spools require deliberate operator reconciliation after independently verified cleanup on the original SSH host, never a newly rebound Target.') }}</li>
                        <li>{{ __('Target Batch concurrency limits apply only to active remote operations, not the number of registered or selected Targets. A single scheduled worker processes children one at a time; launch separately authorized workers to use higher concurrency. The worker time budget is checked between children, never used to terminate a running remote effect.') }}</li>
                        <li>{{ __('Selecting up to 600 seconds for a synchronous SSH command requires the hosting PHP worker, HTTP proxy and MCP client to support that duration. An unsupported hop can terminate the HTTP request even when the remote effect is uncertain. Use detached SSH Jobs for longer or uncertain work.') }}</li>
                        <li>{{ __('Values cannot override PHP worker, proxy/CDN, filesystem or actual client limits. These bounded ranges remain provisional pending operational measurements.') }}</li>
                    </ul>
                </details>

                @foreach ($categories as $category)
                    <section class="operations-category" data-operations-category="{{ 'settings-'.$category['groups'][0] }}" aria-label="{{ $category['title'] }}">
                        @foreach ($category['groups'] as $groupId)
                            @php
                                $group = $groups[$groupId];
                            @endphp
                            <fieldset class="operations-group" tabindex="-1" id="settings-{{ $group['id'] }}">
                                <legend>{{ $group['title'] }}</legend>
                                <p class="field-help operations-group-intro reading-width">{{ $group['description'] }}</p>
                                <div class="operations-field-grid">
                                    @foreach ($group['keys'] as $key)
                                        @php
                                            $range = $definitions[$key];
                                            $isTime = str_ends_with($key, '_seconds');
                                            $batchCountKeys = [
                                                'batch_max_parallelism', 'batch_global_active',
                                                'batch_user_active', 'batch_worker_max_children',
                                            ];
                                            $isRate = str_ends_with($key, '_operations_per_minute');
                                            $unit = $isRate ? __('operations/min') : (str_ends_with($key, '_hours') ? __('hours')
                                                : ($key === 'ssh_job_max_active_per_user' ? __('jobs')
                                                    : ($key === 'dcr_registration_capacity' ? __('clients')
                                                        : (in_array($key, $batchCountKeys, true) ? __('children')
                                                            : ($isTime ? __('seconds') : __('KiB'))))));
                                            $fieldId = 'setting_'.$key;
                                            $effective = $state['overrides'][$key] ?? $defaults[$key];
                                            if (in_array($key, ['wp_response_kib', 'wp_readonly_response_kib'], true)) {
                                                $effective = min(max(1, $effective), $bufferedResponseCeilingBytes / 1024);
                                            }
                                            if ($key === 'wp_request_timeout_seconds') {
                                                $effective = max($effective, $state['overrides']['wp_connect_timeout_seconds'] ?? $defaults['wp_connect_timeout_seconds']);
                                            }
                                            $isIntegerUnit = $isRate || $isTime || str_ends_with($key, '_hours') || str_ends_with($key, '_per_user')
                                                || $key === 'dcr_registration_capacity' || in_array($key, $batchCountKeys, true);
                                            $formattedEffective = $isIntegerUnit ? $effective : number_format($effective, 2);
                                            $formattedDefault = $isIntegerUnit ? $defaults[$key] : number_format($defaults[$key], 2);
                                            $overridden = array_key_exists($key, $state['overrides']);
                                            $saved = $state['overrides'][$key] ?? '';
                                            $draft = $staleDraft ? $saved : old('values.'.$key, $saved);
                                            // A malformed nested request must not break the recovery page.
                                            $draft = is_scalar($draft) || $draft === null ? $draft : $saved;
                                            $fieldError = !$staleDraft && $errors->has('values.'.$key);
                                        @endphp
                                        <div class="operations-setting field">
                                            <label for="{{ $fieldId }}">{{ $descriptions[$key] }}</label>
                                            <div class="operations-setting-control">
                                                <input
                                                    id="{{ $fieldId }}"
                                                    type="number"
                                                    inputmode="numeric"
                                                    name="values[{{ $key }}]"
                                                    min="{{ $range['minimum'] }}"
                                                    max="{{ $range['maximum'] }}"
                                                    step="1"
                                                    placeholder="{{ $defaults[$key] }}"
                                                    value="{{ $draft }}"
                                                    data-admin-saved-value="{{ $saved }}"
                                                    aria-describedby="{{ $fieldId }}_info{{ $fieldError ? ' '.$fieldId.'_error' : '' }}"
                                                    @if($fieldError) aria-invalid="true" @endif
                                                >
                                                <span class="operations-unit">{{ $unit }}</span>
                                                <button type="button" class="operations-reset button button-secondary"
                                                    data-clear-setting="{{ $fieldId }}" hidden>{{ __('Use default') }}</button>
                                            </div>
                                            <div class="operations-setting-meta" id="{{ $fieldId }}_info">
                                                <p>{{ __('Current effective') }}: <strong>{{ $formattedEffective }} {{ $unit }}</strong>
                                                    <span class="operations-setting-source">{{ $overridden ? __('Custom override') : __('Source default') }}</span>
                                                </p>
                                                <p class="field-help">{{ __('Source default: :value :unit. Allowed: :min–:max. Leave empty to restore the default.', [
                                                    'value' => $formattedDefault,
                                                    'unit' => $unit,
                                                    'min' => $range['minimum'],
                                                    'max' => $range['maximum'],
                                                ]) }}</p>
                                            </div>
                                            @if($fieldError)
                                                <p class="form-error" id="{{ $fieldId }}_error" role="alert">{{ $errors->first('values.'.$key) }}</p>
                                            @endif
                                        </div>
                                    @endforeach
                                </div>
                            </fieldset>
                        @endforeach
                    </section>
                @endforeach
            </div>
            <div class="panel panel-wide">
                @unless($staleDraft)
                    @error('values')<p class="form-error" role="alert">{{ $message }}</p>@enderror
                    @error('version')<p class="form-error" role="alert">{{ $message }}</p>@enderror
                @endunless

                <fieldset class="operations-group operations-confirmation" tabindex="-1" id="settings-confirmation">
                    <legend>{{ __('Confirm changes') }}</legend>
                    <p class="field-help">{{ __('Editing these limits does not grant any new Target permission, unlock binary transfer, or replace an external server setting. Changes are version-checked and audited.') }}</p>
                    <p class="panel-note" data-operations-draft-summary role="status" hidden
                        data-no-changes="{{ __('No draft changes.') }}"
                        data-changes="{{ __(':count changed settings across all sections.') }}"></p>
                    <div class="field">
                        <label for="current_password">{{ __('Current Owner password') }}</label>
                        <input id="current_password" type="password" name="current_password" data-admin-requires-intent required
                            autocomplete="current-password" maxlength="255"
                            aria-describedby="current-password-help{{ $errors->has('current_password') ? ' current-password-error' : '' }}"
                            @error('current_password') aria-invalid="true" @enderror>
                        <p class="field-help" id="current-password-help">{{ __('Required to authorize any settings change. The password is never stored as an override or logged.') }}</p>
                        @unless($staleDraft)
                            @error('current_password')<p class="form-error" id="current-password-error" role="alert">{{ $message }}</p>@enderror
                        @endunless
                    </div>
                    <div class="operations-save-row">
                        <button class="button button-primary" type="submit">{{ __('Save operational settings') }}</button>
                        <p class="field-help">{{ __('Blank numeric fields restore the configured defaults when saved.') }}</p>
                    </div>
                </fieldset>
            </div>
        </div>
    </form>
</section>


@endsection
