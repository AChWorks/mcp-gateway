<div class="action-row">
    <form method="post" action="{{ route('admin.connection-relays.test', $relay) }}">
        @csrf
        <button class="button button-secondary" type="submit">{{ __('Test Relay connection') }}</button>
    </form>
</div>
<details name="relay-action" class="target-help-details" @if ($errors->any() && old('relay_action_id') === (string) $relay->id && old('relay_action') === 'reveal') open @endif>
    <summary>{{ __('View and edit configuration') }}</summary>
    <form method="post" class="form-stack" action="{{ route('admin.connection-relays.reveal', $relay) }}" autocomplete="off" data-turbo="false">
        @csrf
        <input type="hidden" name="relay_action" value="reveal">
        <input type="hidden" name="relay_action_id" value="{{ $relay->id }}">
        <div class="field">
            <label for="relay-reveal-{{ $relay->id }}">{{ __('Current Owner password') }}</label>
            <input type="password" id="relay-reveal-{{ $relay->id }}" name="current_password" autocomplete="current-password" data-admin-requires-intent maxlength="255" required>
        </div>
        <button class="button button-secondary" type="submit">{{ __('Show configuration') }}</button>
    </form>
</details>
