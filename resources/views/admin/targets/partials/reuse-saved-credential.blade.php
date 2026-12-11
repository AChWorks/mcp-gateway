@if($hasCredential && request()->user()?->role === \App\Domain\Access\GatewayRole::Owner)
    <div class="field">
        <label class="checkbox-option">
            <input type="checkbox" name="reuse_saved_credential" value="yes" aria-describedby="{{ $reuseId }}-help">
            <span>{{ __('Reuse saved credential for compatible connection changes') }}</span>
        </label>
        <p id="{{ $reuseId }}-help" class="field-help">{{ $reuseHelp }}</p>
        @error('reuse_saved_credential')<p class="field-error" role="alert">{{ $message }}</p>@enderror
    </div>
@endif
