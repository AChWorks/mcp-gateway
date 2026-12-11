<form id="ssh-reconfiguration" class="form-stack" method="post"
    action="{{ route('admin.targets.configuration.update', ['target' => $target->target_id]) }}" aria-describedby="ssh-configuration-help{{ $errors->has('configuration_revision') ? ' ssh-configuration-revision-error' : '' }}{{ $errors->has('configuration') ? ' ssh-configuration-error' : '' }}">
    @csrf
    @method('PUT')
    <input type="hidden" name="configuration_revision" value="{{ $configurationRevision }}">
    @error('configuration_revision')<p class="form-error" role="alert" id="ssh-configuration-revision-error">{{ $message }}</p>@enderror
    @error('configuration')<p class="form-error" role="alert" id="ssh-configuration-error">{{ $message }}</p>@enderror
    <p class="field-help" id="ssh-configuration-help">{{ __('Changing the SSH port, host, username, host key or login secret clears the old connection verification. Verify the new host and login afterward. Leave secret fields empty to retain the current encrypted login credential when the login method, verified host key and username are unchanged. The Owner can explicitly retain it for a changed username on the same verified server.') }}</p>
    <div class="target-field-grid">
        <div class="field">
            <label for="ssh_edit_host">{{ __('SSH host or IP address') }}</label>
            <input id="ssh_edit_host" name="ssh_host" type="text" maxlength="253" required spellcheck="false"
                autocomplete="off" value="{{ old('ssh_host', $sshConfig->host) }}" @error('ssh_host') aria-invalid="true" aria-describedby="ssh_edit_host-error" @enderror>
            @error('ssh_host')<p class="form-error" role="alert" id="ssh_edit_host-error">{{ $message }}</p>@enderror
        </div>
        <div class="field">
            <label for="ssh_edit_port">{{ __('TCP port') }}</label>
            <input id="ssh_edit_port" name="ssh_port" type="number" min="1" max="65535" required
                value="{{ old('ssh_port', $sshConfig->port) }}" @error('ssh_port') aria-invalid="true" aria-describedby="ssh_edit_port-error" @enderror>
            @error('ssh_port')<p class="form-error" role="alert" id="ssh_edit_port-error">{{ $message }}</p>@enderror
        </div>
        <div class="field target-span-all">
            <label for="ssh_edit_username">{{ __('SSH OS username') }}</label>
            <input id="ssh_edit_username" name="ssh_username" type="text" maxlength="128" required autocomplete="off" data-admin-manual-entry data-admin-server-value="{{ old('ssh_username', $sshConfig->username) }}"
                autocomplete="off" spellcheck="false" value="{{ old('ssh_username', $sshConfig->username) }}" @error('ssh_username') aria-invalid="true" aria-describedby="ssh_edit_username-error" @enderror>
            @error('ssh_username')<p class="form-error" role="alert" id="ssh_edit_username-error">{{ $message }}</p>@enderror
        </div>
    </div>
    <div class="target-subsection">
        <h3>{{ __('SSH connection route') }}</h3>
        <p class="field-help">{{ __('Changing only the route preserves the stored login and clears network-path verification. Reverse SSH requires a separately provisioned, restricted OpenSSH forward from the remote Target to an Gateway host loopback listener, plus an exact Gateway operator approval. An old retained Job cannot be moved to the new route.') }}</p>
        <div class="field">
            <label for="ssh_edit_route_mode">{{ __('Connection route') }}</label>
            <select id="ssh_edit_route_mode" name="ssh_route_mode">
                <option value="direct" @selected(old('ssh_route_mode', $target->usesReverseRoute() ? 'reverse' : 'direct') === 'direct')>{{ __('Direct SSH (default)') }}</option>
                <option value="reverse" @selected(old('ssh_route_mode', $target->usesReverseRoute() ? 'reverse' : 'direct') === 'reverse')>{{ __('Owner-approved Reverse SSH') }}</option>
            </select>
            @error('ssh_route_mode')<p class="form-error" role="alert">{{ $message }}</p>@enderror
        </div>
        <div class="target-field-grid" data-ssh-reverse-route @if(old('ssh_route_mode', $target->usesReverseRoute() ? 'reverse' : 'direct') !== 'reverse') hidden @endif>
            <div class="field">
                <label for="ssh_edit_reverse_port">{{ __('Approved Gateway host loopback listener port') }}</label>
                <input id="ssh_edit_reverse_port" name="ssh_reverse_port" type="number" min="1024" max="65535"
                    value="{{ old('ssh_reverse_port', $target->reverse_listener_port) }}">
                @error('ssh_reverse_port')<p class="form-error" role="alert">{{ $message }}</p>@enderror
            </div>
            <div class="field">
                <label for="ssh_edit_tunnel_identity">{{ __('Gateway-approved tunnel identity') }}</label>
                <input id="ssh_edit_tunnel_identity" name="ssh_tunnel_identity" type="text" maxlength="80"
                    autocomplete="off" spellcheck="false" value="{{ old('ssh_tunnel_identity', $target->reverse_tunnel_identity) }}">
                @error('ssh_tunnel_identity')<p class="form-error" role="alert">{{ $message }}</p>@enderror
            </div>
        </div>
        <p class="field-help">{{ __('To switch back to Direct without JavaScript, clear the reverse listener and identity fields before saving.') }}</p>
    </div>
    <div class="target-subsection">
        <h3>{{ __('Trusted server identity') }}</h3>
        <p class="field-help" id="ssh-edit-host-key-help">{{ __('This is the server PUBLIC host key, not your PRIVATE login key. Verify any change through an independent server console before confirming.') }}</p>
        <p class="field-help">{{ __('Currently pinned SHA256 fingerprint:') }} <code>{{ $sshFingerprint }}</code></p>
        <div class="field">
            <label for="ssh_edit_host_key">{{ __('Verified OpenSSH server public host key') }}</label>
            <textarea id="ssh_edit_host_key" name="ssh_host_key" rows="3" maxlength="4096"
                required spellcheck="false" autocomplete="off" @error('ssh_host_key') aria-invalid="true" @enderror aria-describedby="ssh-edit-host-key-help{{ $errors->has('ssh_host_key') ? ' ssh_edit_host_key-error' : '' }}">{{ old('ssh_host_key', $sshConfig->pinned_host_key) }}</textarea>
            @error('ssh_host_key')<p class="form-error" role="alert" id="ssh_edit_host_key-error">{{ $message }}</p>@enderror
        </div>
        <label class="target-trust-confirmation">
            <input type="checkbox" name="ssh_trust_confirmed" value="yes" required
                @checked(old('ssh_trust_confirmed') === 'yes') id="ssh_edit_trust_confirmed" @error('ssh_trust_confirmed') aria-invalid="true" @enderror aria-describedby="ssh-edit-host-key-help{{ $errors->has('ssh_trust_confirmed') ? ' ssh_edit_trust_confirmed-error' : '' }}">
            <span>{{ __('I independently verified the intended SSH endpoint and this exact server public host key.') }}</span>
        </label>
        @error('ssh_trust_confirmed')<p class="form-error" role="alert" id="ssh_edit_trust_confirmed-error">{{ $message }}</p>@enderror
    </div>
    <div class="target-subsection">
        <h3>{{ __('Login credential') }}</h3>
        <div class="field">
            <label for="ssh_edit_auth_method">{{ __('SSH authentication method') }}</label>
            <select id="ssh_edit_auth_method" name="ssh_auth_method" required @error('ssh_auth_method') aria-invalid="true" @enderror aria-describedby="ssh-edit-auth-help{{ $errors->has('ssh_auth_method') ? ' ssh_edit_auth_method-error' : '' }}">
                <option value="password" @selected(old('ssh_auth_method', $sshConfig->auth_method) === 'password')>{{ __('Password only') }}</option>
                <option value="private_key" @selected(old('ssh_auth_method', $sshConfig->auth_method) === 'private_key')>{{ __('Private key only') }}</option>
            </select>
            <p class="field-help" id="ssh-edit-auth-help">{{ __('Switching login method requires a new password or private key. This form never displays or restores stored secrets.') }}</p>
            @error('ssh_auth_method')<p class="form-error" role="alert" id="ssh_edit_auth_method-error">{{ $message }}</p>@enderror
        </div>
        <div class="field" data-edit-ssh-credential="password">
            <label for="ssh_edit_password">{{ __('New SSH login password (optional if unchanged)') }}</label>
            <input id="ssh_edit_password" type="password" name="ssh_password" maxlength="4096"
                autocomplete="new-password" @error('ssh_password') aria-invalid="true" aria-describedby="ssh_edit_password-error" @enderror>
            @error('ssh_password')<p class="form-error" role="alert" id="ssh_edit_password-error">{{ $message }}</p>@enderror
        </div>
        <div class="field" data-edit-ssh-credential="private_key">
            <label for="ssh_edit_private_key">{{ __('New SSH private login key (optional if unchanged)') }}</label>
            <textarea id="ssh_edit_private_key" name="ssh_private_key" rows="5" maxlength="16384"
                spellcheck="false" autocomplete="off" @error('ssh_private_key') aria-invalid="true" aria-describedby="ssh_edit_private_key-error" @enderror></textarea>
            @error('ssh_private_key')<p class="form-error" role="alert" id="ssh_edit_private_key-error">{{ $message }}</p>@enderror
            <label for="ssh_edit_passphrase">{{ __('SSH private key passphrase (optional if unchanged)') }}</label>
            <input id="ssh_edit_passphrase" type="password" name="ssh_passphrase" maxlength="4096"
                autocomplete="new-password" @error('ssh_passphrase') aria-invalid="true" aria-describedby="ssh_edit_passphrase-error" @enderror>
            @error('ssh_passphrase')<p class="form-error" role="alert" id="ssh_edit_passphrase-error">{{ $message }}</p>@enderror
        </div>
        @include('admin.targets.partials.reuse-saved-credential', ['hasCredential' => $sshHasCredential, 'reuseId' => 'ssh-reuse-login', 'reuseHelp' => __('For a different username on the same independently verified server, keep the saved login credential only if it is valid for that account. A different server key or authentication method requires its own login material.')])
    </div>
    <div class="field">
        <label for="ssh_config_owner_password">{{ __('Your current Gateway password') }}</label>
        <input id="ssh_config_owner_password" type="password" name="current_password" data-admin-requires-intent required maxlength="255"
            autocomplete="current-password" @error('current_password') aria-invalid="true" aria-describedby="ssh_config_owner_password-error" @enderror>
        @error('current_password')<p class="form-error" role="alert" id="ssh_config_owner_password-error">{{ $message }}</p>@enderror
    </div>
    <div class="target-create-actions">
        <button class="button button-primary" type="submit">{{ __('Save SSH settings and require re-verification') }}</button>
    </div>
</form>
