<div class="field">
    <input type="hidden" name="form_id" value="{{ $fieldId }}">
    <label for="password-{{ $fieldId }}">{{ __('Current password') }}</label>
    <input id="password-{{ $fieldId }}" name="current_password" type="password" data-admin-requires-intent autocomplete="current-password" required maxlength="255"
        @if (old('form_id') === $fieldId && $errors->has('current_password')) aria-invalid="true" aria-describedby="password-{{ $fieldId }}-error" @endif>
    @if (old('form_id') === $fieldId)
        @error('current_password')<p class="field-error" id="password-{{ $fieldId }}-error" role="alert">{{ $message }}</p>@enderror
    @endif
</div>
