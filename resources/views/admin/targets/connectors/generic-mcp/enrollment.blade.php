<fieldset class="target-form-section" data-connector-panel="generic_mcp" @if($selected !== 'generic_mcp') hidden disabled @endif>
    <legend>{{ __('3. Generic MCP') }}</legend>
    <p class="field-help">{{ __('Register a compatible MCP server using public HTTP, HTTPS or a private service of a registered SSH Target. Registration saves connection settings; Test connection checks its live tool catalog without executing a tool.') }}</p>
    @include('admin.targets.connectors.generic-mcp.fields', ['mcpEditing' => false, 'mcpPrefix' => 'mcp-create'])
    <div class="field" data-generic-mcp-enrollment-password>
        <label for="mcp-create-password">{{ __('Your current Gateway password') }}</label>
        <input id="mcp-create-password" type="password" name="current_password" maxlength="255"
            autocomplete="current-password" data-admin-requires-intent
            @error('current_password') aria-invalid="true" @enderror
            aria-describedby="mcp-create-password-help{{ $errors->has('current_password') ? ' mcp-create-password-error' : '' }}">
        <p class="field-help" id="mcp-create-password-help">{{ __('Required when storing a bearer token, selecting a Relay or delegating a private SSH service. Your Gateway password is not sent to the MCP server.') }}</p>
        @error('current_password')<p class="field-error" role="alert" id="mcp-create-password-error">{{ $message }}</p>@enderror
    </div>
</fieldset>
