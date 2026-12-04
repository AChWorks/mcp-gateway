<div class="field{{ $name === 'current_password' ? ' field-compact' : '' }}">
    <label for="{{ $prefix.$name }}">{{ $label }}</label>
    <input id="{{ $prefix.$name }}" type="{{ $type }}" name="{{ $name }}" @if($type !== 'password') value="{{ $value }}" @endif
        @required($required) autocomplete="{{ $name === 'current_password' ? 'current-password' : ($type === 'password' ? 'new-password' : 'off') }}"
        @if($name === 'current_password') data-admin-requires-intent @endif
        spellcheck="false" @if($type === 'url') inputmode="url" @endif
        @error($name) aria-invalid="true" @enderror aria-describedby="{{ $prefix.$name }}-help{{ $errors->has($name) ? ' '.$prefix.$name.'-error' : '' }}">
    <p class="field-help" id="{{ $prefix.$name }}-help">{{ $help }}</p>
    @error($name)<p class="field-error" role="alert" id="{{ $prefix.$name }}-error">{{ $message }}</p>@enderror
</div>
