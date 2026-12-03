<fieldset class="target-form-section" data-rest-extra>
    <legend>{{ __('Additional credential') }}</legend>
    <div class="form-grid">
        <div class="field">
            <label for="{{ $prefix }}extra-{{ $index }}-mode">{{ __('Authentication') }}</label>
            <select id="{{ $prefix }}extra-{{ $index }}-mode" name="rest_extra_auth[{{ $index }}][mode]" data-rest-extra-mode>
                <option value="">{{ __('Not used') }}</option>
                <option value="api_key">{{ __('API key') }}</option>
                <option value="bearer">{{ __('Bearer token') }}</option>
                <option value="basic">{{ __('Basic authentication') }}</option>
            </select>
        </div>
        <div class="field" data-rest-extra-for="api_key">
            <label for="{{ $prefix }}extra-{{ $index }}-location">{{ __('API key location') }}</label>
            <select id="{{ $prefix }}extra-{{ $index }}-location" name="rest_extra_auth[{{ $index }}][location]">
                <option value="header">{{ __('Header') }}</option><option value="query">{{ __('Query parameter') }}</option><option value="cookie">{{ __('Cookie') }}</option>
            </select>
        </div>
        <div class="field" data-rest-extra-for="api_key">
            <label for="{{ $prefix }}extra-{{ $index }}-name">{{ __('API key name') }}</label>
            <input id="{{ $prefix }}extra-{{ $index }}-name" name="rest_extra_auth[{{ $index }}][name]" autocomplete="off">
        </div>
        <div class="field" data-rest-extra-for="basic">
            <label for="{{ $prefix }}extra-{{ $index }}-username">{{ __('Basic authentication username') }}</label>
            <input id="{{ $prefix }}extra-{{ $index }}-username" name="rest_extra_auth[{{ $index }}][username]" autocomplete="off">
        </div>
        <div class="field" data-rest-extra-for="api_key bearer basic">
            <label for="{{ $prefix }}extra-{{ $index }}-secret">{{ __('Credential value') }}</label>
            <input id="{{ $prefix }}extra-{{ $index }}-secret" type="password" name="rest_extra_auth[{{ $index }}][secret]" autocomplete="new-password">
        </div>
    </div>
    <button class="button button-secondary" type="button" data-rest-remove hidden>{{ __('Remove binding from draft') }}</button>
</fieldset>
