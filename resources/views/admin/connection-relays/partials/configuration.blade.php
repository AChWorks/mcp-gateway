<div class="target-field-grid">
    <div class="field">
        <label for="relay-type">{{ __('Relay type') }}</label>
        <select id="relay-type" name="relay_type" data-relay-type>
            @foreach (['auto' => __('Auto-detect'), 'xray' => 'Xray', 'wireguard' => 'WireGuard', 'socks' => 'SOCKS5', 'http' => 'HTTP'] as $value => $label)
                <option value="{{ $value }}" @selected($type === $value)>{{ $label }}</option>
            @endforeach
            @unless ($editing)<option value="ssh" data-admin-mode-only hidden disabled>SSH</option>@endunless
        </select>
    </div>
    <div class="field" data-relay-import>
        <label for="relay-import-name">{{ __('Display name (optional)') }}</label>
        <input id="relay-import-name" type="text" name="display_name" maxlength="160" autocomplete="off"
            data-admin-manual-entry data-admin-server-value="{{ $name }}" value="{{ $name }}" placeholder="{{ __('Use configuration name') }}"
            @error('display_name') aria-invalid="true" aria-describedby="relay-import-name-error" @enderror>
        @error('display_name')<p id="relay-import-name-error" class="field-error" role="alert">{{ $message }}</p>@enderror
    </div>
    <div class="field target-span-all" data-relay-import>
        <label for="relay-configuration">{{ __('Configuration') }}</label>
        <textarea id="relay-configuration" name="relay_configuration" required rows="{{ $editing ? 10 : 5 }}"
            autocomplete="off" spellcheck="false" autocapitalize="off" dir="ltr" data-relay-input
            placeholder="{{ __('Paste a share link, Xray JSON, WireGuard profile or proxy URL') }}"
            aria-describedby="relay-format{{ $errors->has('relay_configuration') ? ' relay-configuration-error' : '' }}"
            @error('relay_configuration') aria-invalid="true" @enderror>
{{ $configuration ?? '' }}</textarea>
        <p id="relay-format" class="field-help" role="status" data-relay-format data-prefix="{{ __('Detected') }}">{{ __('VLESS, VMess, Trojan, Shadowsocks, Hysteria2, Xray JSON, WireGuard, SOCKS5 or HTTP.') }}</p>
        @error('relay_configuration')<p class="field-error" role="alert" id="relay-configuration-error">{{ $message }}</p>@enderror
    </div>
</div>
<div class="field field-compact" data-relay-import>
    <label for="relay-configuration-password">{{ __('Current Owner password') }}</label>
    <input id="relay-configuration-password" type="password" name="current_password" autocomplete="current-password" data-admin-requires-intent maxlength="255" required>
</div>
<div class="action-row" data-relay-import>
    <button class="button button-primary" type="submit">{{ $editing ? __('Save changes') : __('Save Relay') }}</button>
    @if ($editing)<a class="button button-secondary" href="{{ route('admin.connection-relays.index') }}">{{ __('Cancel') }}</a>@endif
</div>
