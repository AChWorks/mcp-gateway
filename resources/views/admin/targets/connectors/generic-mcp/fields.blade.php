@php
    $mcpMode = old('mcp_auth_mode', $mcpEditing ? $genericMcpConfig->auth_mode : 'bearer');
@endphp
<div class="field">
    <label for="{{ $mcpPrefix }}-endpoint">{{ __('MCP endpoint URL') }}</label>
    <input id="{{ $mcpPrefix }}-endpoint" type="url" name="mcp_endpoint_url" required maxlength="2048"
        inputmode="url" autocomplete="off" spellcheck="false" dir="ltr"
        placeholder="https://mcp.example.com/mcp"
        value="{{ old('mcp_endpoint_url', $mcpEditing ? $genericMcpConfig->endpoint_url : '') }}"
        @error('mcp_endpoint_url') aria-invalid="true" @enderror
        aria-describedby="{{ $mcpPrefix }}-endpoint-help{{ $errors->has('mcp_endpoint_url') ? ' '.$mcpPrefix.'-endpoint-error' : '' }}">
    <p class="field-help" id="{{ $mcpPrefix }}-endpoint-help">{{ __('Enter the full public HTTPS Streamable HTTP endpoint, including its path, without embedded credentials, query parameters or fragments.') }}</p>
    @error('mcp_endpoint_url')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-endpoint-error">{{ $message }}</p>@enderror
</div>
<div class="field">
    <label for="{{ $mcpPrefix }}-auth">{{ __('Authentication') }}</label>
    <select id="{{ $mcpPrefix }}-auth" name="mcp_auth_mode" data-generic-mcp-auth required
        @error('mcp_auth_mode') aria-invalid="true" @enderror
        aria-describedby="{{ $mcpPrefix }}-auth-help{{ $errors->has('mcp_auth_mode') ? ' '.$mcpPrefix.'-auth-error' : '' }}">
        <option value="bearer" @selected($mcpMode === 'bearer')>{{ __('Bearer token') }}</option>
        <option value="none" @selected($mcpMode === 'none')>{{ __('None') }}</option>
    </select>
    <p class="field-help" id="{{ $mcpPrefix }}-auth-help">{{ __('Select None only if the registered service accepts requests without authentication. Gateway access and Target permissions still apply.') }}</p>
    @error('mcp_auth_mode')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-auth-error">{{ $message }}</p>@enderror
</div>
<div class="field" data-generic-mcp-token>
    <label for="{{ $mcpPrefix }}-token">{{ $mcpEditing ? __('New bearer token (optional if unchanged)') : __('Bearer token') }}</label>
    <input id="{{ $mcpPrefix }}-token" type="password" name="mcp_bearer_token"
        autocomplete="new-password" spellcheck="false" dir="ltr" data-generic-mcp-token-input
        @if(!$mcpEditing) data-required-for-bearer @endif
        @error('mcp_bearer_token') aria-invalid="true" @enderror
        aria-describedby="{{ $mcpPrefix }}-token-help{{ $errors->has('mcp_bearer_token') ? ' '.$mcpPrefix.'-token-error' : '' }}">
    <p class="field-help" id="{{ $mcpPrefix }}-token-help">{{ $mcpEditing
        ? __('Leave blank to retain the existing token only when the endpoint and authentication mode are unchanged. Changing a bearer endpoint requires a new token. Selecting None removes any stored token on Save.')
        : __('Required for Bearer token authentication. Paste the token without the Bearer prefix. It is encrypted and never displayed after saving.') }}</p>
    @error('mcp_bearer_token')<p class="field-error" role="alert" id="{{ $mcpPrefix }}-token-error">{{ $message }}</p>@enderror
</div>
