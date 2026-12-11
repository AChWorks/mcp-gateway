@if($hasCredential && request()->user()?->role === \App\Domain\Access\GatewayRole::Owner)
    <div class="field">
        <label class="checkbox-option">
            <input type="checkbox" name="{{ $reuseField ?? 'reuse_saved_credential' }}" value="yes" aria-describedby="{{ $reuseId }}-help{{ $errors->has($reuseField ?? 'reuse_saved_credential') ? ' '.$reuseId.'-error' : '' }}" @error($reuseField ?? 'reuse_saved_credential') aria-invalid="true" @enderror>
            <span>{{ $reuseLabel ?? __('Reuse saved credential for compatible connection changes') }}</span>
        </label>
        <p id="{{ $reuseId }}-help" class="field-help">{{ $reuseHelp }}</p>
        @error($reuseField ?? 'reuse_saved_credential')<p id="{{ $reuseId }}-error" class="field-error" role="alert">{{ $message }}</p>@enderror
    </div>
@endif
