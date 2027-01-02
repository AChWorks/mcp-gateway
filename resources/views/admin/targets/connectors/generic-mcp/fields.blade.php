@php
    $mcpMode = old('mcp_auth_mode', $mcpEditing ? $genericMcpConfig->auth_mode : 'bearer');
    $mcpTransport = old('mcp_transport', $mcpEditing ? $genericMcpConfig->transport : 'https');
    $mcpService = $mcpEditing ? ($genericMcpPrivateService ?? null) : null;
    $mcpParent = old('mcp_ssh_target', $mcpEditing ? ($genericMcpParentId ?? '') : '');
    $mcpSocket = old('mcp_socket_kind', $mcpService?->remoteSocket !== null ? 'unix' : 'tcp');
@endphp
<div class="target-field-grid" data-generic-mcp-fields>
    <div class="target-field-grid form-grid-conditional target-span-all">
        <div class="field">
            <label for="{{ $mcpPrefix }}-transport">{{ __('Transport') }}</label>
            <select id="{{ $mcpPrefix }}-transport" name="mcp_transport" data-generic-mcp-transport required
                @error('mcp_transport') aria-invalid="true" @enderror
                aria-describedby="{{ $mcpPrefix }}-transport-help{{ $errors->has('mcp_transport') ? ' '.$mcpPrefix.'-transport-error' : '' }}">
                <option value="https" @selected($mcpTransport === 'https')>{{ __('Public HTTP / HTTPS') }}</option>
                <option value="ssh_subsystem" @selected($mcpTransport === 'ssh_subsystem')>{{ __('SSH — Subsystem') }}</option>
                <option value="ssh_stdio" @selected($mcpTransport === 'ssh_stdio')>{{ __('SSH — Native stdio') }}</option>
                <option value="ssh_http" @selected($mcpTransport === 'ssh_http')>{{ __('SSH — Private HTTP') }}</option>
            </select>
            <p class="field-help" id="{{ $mcpPrefix }}-transport-help">{{ __('Private transports reuse a registered SSH Target. Public HTTP or HTTPS retains its independent connection route.') }}</p>
            @error('mcp_transport')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-transport-error">{{ $message }}</p>@enderror
            <noscript><p class="field-help">{{ __('Complete only the fields for the selected transport. Private MCP uses the saved SSH Target route, not an independent Relay selection.') }}</p></noscript>
        </div>
        <div class="field" data-mcp-modes="https ssh_http">
            <label for="{{ $mcpPrefix }}-auth">{{ __('Authentication') }}</label>
            <select id="{{ $mcpPrefix }}-auth" name="mcp_auth_mode" data-generic-mcp-auth data-mcp-required
                @error('mcp_auth_mode') aria-invalid="true" @enderror
                aria-describedby="{{ $mcpPrefix }}-auth-help{{ $errors->has('mcp_auth_mode') ? ' '.$mcpPrefix.'-auth-error' : '' }}">
                <option value="bearer" @selected($mcpMode === 'bearer')>{{ __('Bearer token') }}</option>
                <option value="user_oauth" data-mcp-public-oauth @selected($mcpMode === 'user_oauth')>{{ __('User OAuth') }}</option>
                <option value="none" @selected($mcpMode === 'none')>{{ __('None') }}</option>
            </select>
            <p class="field-help" id="{{ $mcpPrefix }}-auth-help"><span data-mcp-modes="https">{{ __('User OAuth uses each user’s account on public HTTP or HTTPS Targets. Save the Target, discover and review its provider, then link accounts.') }}</span> {{ __('None is for services that accept unauthenticated requests. Gateway permissions still apply.') }}</p>
            @error('mcp_auth_mode')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-auth-error">{{ $message }}</p>@enderror
        </div>
    </div>
    <div class="target-span-all target-field-grid" data-mcp-modes="ssh_subsystem ssh_stdio ssh_http">
        @if(!$mcpNativeAvailable)
            <p class="field-help target-span-all" role="status">{{ __('The optional native OpenSSH transport is not available on this Gateway host. Settings may be saved, but connection tests cannot succeed until the runtime is available.') }}</p>
        @endif
        <div class="field target-span-all">
            <label for="{{ $mcpPrefix }}-ssh-target">{{ __('SSH Target') }}</label>
            <select id="{{ $mcpPrefix }}-ssh-target" name="mcp_ssh_target" data-mcp-required
                @error('mcp_ssh_target') aria-invalid="true" @enderror
                aria-describedby="{{ $mcpPrefix }}-ssh-target-help{{ $errors->has('mcp_ssh_target') ? ' '.$mcpPrefix.'-ssh-target-error' : '' }}">
                <option value="">{{ __('Select a registered SSH Target') }}</option>
                @foreach($mcpSshTargets as $sshTarget)
                    <option value="{{ $sshTarget->target_id }}" @selected($mcpParent === $sshTarget->target_id)>{{ $sshTarget->display_name }} — {{ $sshTarget->target_id }} ({{ $sshTarget->transportKind() }})</option>
                @endforeach
            </select>
            <p class="field-help" id="{{ $mcpPrefix }}-ssh-target-help">{{ __('Requires authority to configure and run commands on the selected SSH Target. Registering delegates only this service to authorized MCP users; it does not grant SSH command or file access. Changing the parent binding requires saving and testing again.') }}</p>
            @if($mcpSshTargets->isEmpty())
                <p class="field-help" role="status">{{ __('No eligible SSH Target with a stored login is available to you.') }}</p>
            @endif
            @error('mcp_ssh_target')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-ssh-target-error">{{ $message }}</p>@enderror
        </div>
    </div>
    <div class="field target-span-all" data-mcp-modes="ssh_subsystem">
        <label for="{{ $mcpPrefix }}-subsystem">{{ __('Subsystem name') }}</label>
        <input id="{{ $mcpPrefix }}-subsystem" name="mcp_subsystem" type="text" data-mcp-required dir="ltr" spellcheck="false" autocomplete="off"
            value="{{ old('mcp_subsystem', $mcpService?->subsystem ?? '') }}" placeholder="mcp-service"
            @error('mcp_subsystem') aria-invalid="true" aria-describedby="{{ $mcpPrefix }}-subsystem-error" @enderror>
        @error('mcp_subsystem')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-subsystem-error">{{ $message }}</p>@enderror
    </div>
    <div class="target-field-grid target-span-all" data-mcp-modes="ssh_stdio">
        <div class="field target-span-all">
            <label for="{{ $mcpPrefix }}-executable">{{ __('Executable') }}</label>
            <input id="{{ $mcpPrefix }}-executable" name="mcp_executable" data-mcp-required dir="ltr" autocomplete="off" spellcheck="false"
                value="{{ old('mcp_executable', $mcpService?->executable ?? '') }}" placeholder="/usr/local/bin/mcp-server"
                @error('mcp_executable') aria-invalid="true" aria-describedby="{{ $mcpPrefix }}-executable-error" @enderror>
            @error('mcp_executable')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-executable-error">{{ $message }}</p>@enderror
        </div>
        <div class="field target-span-all">
            <label for="{{ $mcpPrefix }}-arguments">{{ __('Arguments (one per line)') }}</label>
            <textarea id="{{ $mcpPrefix }}-arguments" name="mcp_arguments" dir="ltr" rows="4" autocomplete="off" spellcheck="false"
                aria-describedby="{{ $mcpPrefix }}-arguments-help{{ $errors->has('mcp_arguments') ? ' '.$mcpPrefix.'-arguments-error' : '' }}"
                @error('mcp_arguments') aria-invalid="true" @enderror>{{ $mcpService && $mcpService->arguments !== [] ? implode("\n", $mcpService->arguments)."\n" : '' }}</textarea>
            <p class="field-help" id="{{ $mcpPrefix }}-arguments-help">{{ __('Each line is one literal argument, including spaces. Use an extra blank line for an empty final argument. Do not embed credentials; changed arguments must be re-entered after validation errors.') }}</p>
            @error('mcp_arguments')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-arguments-error">{{ $message }}</p>@enderror
        </div>
        <div class="field target-span-all">
            <label for="{{ $mcpPrefix }}-cwd">{{ __('Working directory (optional)') }}</label>
            <input id="{{ $mcpPrefix }}-cwd" name="mcp_working_directory" dir="ltr" autocomplete="off" spellcheck="false"
                value="{{ old('mcp_working_directory', $mcpService?->workingDirectory ?? '') }}" placeholder="/opt/mcp-server"
                @error('mcp_working_directory') aria-invalid="true" aria-describedby="{{ $mcpPrefix }}-cwd-error" @enderror>
            @error('mcp_working_directory')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-cwd-error">{{ $message }}</p>@enderror
        </div>
    </div>
    <div class="target-field-grid form-grid-conditional target-span-all" data-mcp-modes="ssh_http">
        <div class="field">
            <label for="{{ $mcpPrefix }}-socket-kind">{{ __('Private endpoint type') }}</label>
            <select id="{{ $mcpPrefix }}-socket-kind" name="mcp_socket_kind" data-mcp-socket-kind>
                <option value="tcp" @selected($mcpSocket === 'tcp')>{{ __('TCP loopback') }}</option>
                <option value="unix" @selected($mcpSocket === 'unix')>{{ __('Unix socket') }}</option>
            </select>
        </div>
        <div class="field" data-mcp-unix-socket>
            <label for="{{ $mcpPrefix }}-remote-socket">{{ __('Remote socket path') }}</label>
            <input id="{{ $mcpPrefix }}-remote-socket" name="mcp_remote_socket" dir="ltr" autocomplete="off" spellcheck="false"
                value="{{ old('mcp_remote_socket', $mcpService?->remoteSocket ?? '') }}" placeholder="/run/mcp/service.sock"
                @error('mcp_remote_socket') aria-invalid="true" aria-describedby="{{ $mcpPrefix }}-remote-socket-error" @enderror>
            @error('mcp_remote_socket')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-remote-socket-error">{{ $message }}</p>@enderror
        </div>
    </div>
    <div class="target-field-grid target-span-all" data-mcp-modes="https ssh_http">
        <div class="field target-span-all">
            <label for="{{ $mcpPrefix }}-endpoint">{{ __('MCP endpoint URL') }}</label>
            <input id="{{ $mcpPrefix }}-endpoint" type="url" name="mcp_endpoint_url" data-mcp-required maxlength="2048"
                inputmode="url" autocomplete="off" spellcheck="false" dir="ltr"
                placeholder="https://mcp.example.com/mcp"
                value="{{ old('mcp_endpoint_url', $mcpEditing ? $genericMcpConfig->endpoint_url : '') }}"
                @error('mcp_endpoint_url') aria-invalid="true" @enderror
                aria-describedby="{{ $mcpPrefix }}-endpoint-help{{ $errors->has('mcp_endpoint_url') ? ' '.$mcpPrefix.'-endpoint-error' : '' }}">
            <p class="field-help" id="{{ $mcpPrefix }}-endpoint-help">{{ __('Enter the full Streamable HTTP endpoint, including any fixed routing query. Use credential fields for secrets; URL fragments are not supported.') }} <span data-mcp-modes="ssh_http">{{ __('Private HTTP uses the SSH host loopback address (for example http://127.0.0.1:8765/mcp) or the HTTP Host and path expected by the registered Unix service.') }}</span></p>
            @error('mcp_endpoint_url')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-endpoint-error">{{ $message }}</p>@enderror
        </div>
        <div class="target-span-all" data-mcp-modes="https">
            @include('admin.targets.partials.web-tls', ['name' => 'mcp_verify_tls', 'urlName' => 'mcp_endpoint_url', 'savedUrl' => $mcpEditing ? $genericMcpConfig->endpoint_url : '', 'verified' => $mcpEditing ? $genericMcpConfig->verify_tls : true])
        </div>
        <div class="field target-span-all" data-generic-mcp-token>
            <label for="{{ $mcpPrefix }}-token">{{ $mcpEditing ? __('New bearer token (optional if unchanged)') : __('Bearer token') }}</label>
            <input id="{{ $mcpPrefix }}-token" type="password" name="mcp_bearer_token"
                autocomplete="new-password" spellcheck="false" dir="ltr" data-generic-mcp-token-input
                @if(!$mcpEditing) data-required-for-bearer @endif
                @error('mcp_bearer_token') aria-invalid="true" @enderror
                aria-describedby="{{ $mcpPrefix }}-token-help{{ $errors->has('mcp_bearer_token') ? ' '.$mcpPrefix.'-token-error' : '' }}">
            <p class="field-help" id="{{ $mcpPrefix }}-token-help">{{ $mcpEditing
                ? __('Leave blank to retain the existing token only when the service binding and authentication mode are unchanged. For a path or certificate verification change on the same origin, the Owner may explicitly reuse a valid saved token. Selecting None removes any stored token on Save.')
                : __('Required for Bearer token authentication. Paste the token without the Bearer prefix. It is encrypted and never displayed after saving.') }}</p>
            @error('mcp_bearer_token')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-token-error">{{ $message }}</p>@enderror
            @if($mcpEditing && !$genericMcpConfig->isPrivate())
                @include('admin.targets.partials.reuse-saved-credential', ['hasCredential' => $genericMcpHasCredential, 'reuseId' => 'mcp-reuse-token', 'reuseHelp' => __('Reuse the saved bearer token only for the same scheme, host and port. A different origin or service identity requires its own credential.')])
            @endif
        </div>
    </div>
</div>
