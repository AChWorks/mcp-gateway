<form class="form-stack" method="post" enctype="multipart/form-data" action="{{ route('admin.targets.configuration.update', ['target' => $target->target_id]) }}">
    @csrf
    @method('PUT')
    <input type="hidden" name="configuration_revision" value="{{ $configurationRevision }}">
    @error('configuration_revision')<p class="field-error" role="alert">{{ $message }} {{ __('Reload before saving again.') }}</p>@enderror
    @include('admin.targets.connectors.rest.fields', ['restEditing' => true])
    <button class="button button-primary" type="submit">{{ __('Save API connection settings') }}</button>
</form>
