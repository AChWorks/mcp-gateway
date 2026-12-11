<fieldset class="target-form-section">
    <legend>{{ __('Saved additional credential :number', ['number' => $index]) }}</legend>
    <p class="field-help">{{ match($binding['mode']) {
        'api_key' => __('API key — :location: :name', ['location' => $binding['location'], 'name' => $binding['name']]),
        'basic' => __('Basic authentication'),
        'bearer' => __('Bearer token'),
        default => __('Saved authentication binding'),
    } }}</p>
    <div class="field">
        <label for="{{ $prefix }}saved-{{ $index }}-secret">{{ __('Replacement credential value') }}</label>
        <input id="{{ $prefix }}saved-{{ $index }}-secret" type="password" name="rest_saved_auth[{{ $index }}][secret]" autocomplete="new-password" aria-describedby="{{ $prefix }}saved-{{ $index }}-help" @error('rest_saved_auth.'.$index.'.secret') aria-invalid="true" @enderror>
        <p id="{{ $prefix }}saved-{{ $index }}-help" class="field-help">{{ __('Leave blank to keep the saved value.') }}</p>
    </div>
    <label class="checkbox-option">
        <input type="checkbox" name="rest_saved_auth[{{ $index }}][remove]" value="1">
        <span>{{ __('Remove this saved binding') }}</span>
    </label>
</fieldset>
