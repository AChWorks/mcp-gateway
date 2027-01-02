<div class="field" data-web-tls="{{ $urlName }}" data-api-field="{{ $apiField ?? '' }}">
    <label class="checkbox-row">
        @if (!old($name, $verified ?? true))
            <input type="hidden" data-tls-origin name="{{ $name }}_origin" value="{{ \App\Support\TargetFormInput::originKey(old($urlName, $savedUrl ?? '')) }}">
        @endif
        <input type="hidden" name="{{ $name }}" value="0">
        <input type="checkbox" name="{{ $name }}" value="1" @checked(old($name, $verified ?? true))>
        {{ __('Verify TLS certificate') }}
    </label>
    <p class="field-help" data-tls-warning>{{ __('HTTP sends data without encryption. Disabling verification skips server identity checks for this HTTPS origin.') }}</p>
</div>
