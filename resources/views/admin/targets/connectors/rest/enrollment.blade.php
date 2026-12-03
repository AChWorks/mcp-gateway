<fieldset class="target-form-section" data-connector-panel="generic_rest" @if($selected !== 'generic_rest') hidden disabled @endif>
    <legend>{{ __('3. Generic REST API') }}</legend>
    @include('admin.targets.connectors.rest.fields', ['restEditing' => false, 'restConfig' => null, 'restHasCredential' => false])
</fieldset>
