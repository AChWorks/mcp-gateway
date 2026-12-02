<form class="form-stack" method="post" action="{{ route('admin.targets.configuration.update', ['target' => $target->target_id]) }}">
    @csrf
    @method('PUT')
    <input type="hidden" name="configuration_revision" value="{{ $configurationRevision }}">
    @error('configuration_revision')<p class="field-error" role="alert">{{ $message }}</p>@enderror
    @error('configuration')<p class="field-error" role="alert">{{ $message }}</p>@enderror
    @include('admin.targets.connectors.generic-mcp.fields', ['mcpEditing' => true, 'mcpPrefix' => 'mcp-edit'])
    <div class="field">
        <label for="mcp-edit-password">{{ __('Your current Gateway password') }}</label>
        <input id="mcp-edit-password" type="password" name="current_password" maxlength="255"
            autocomplete="current-password" data-admin-requires-intent required
            @if(session('target_configuration_failed')) @error('current_password') aria-invalid="true" aria-describedby="mcp-edit-password-error" @enderror @endif>
        @if(session('target_configuration_failed'))
            @error('current_password')<p class="field-error" role="alert" id="mcp-edit-password-error">{{ $message }}</p>@enderror
        @endif
    </div>
    <button class="button button-primary" type="submit">{{ __('Save MCP connection settings') }}</button>
</form>
