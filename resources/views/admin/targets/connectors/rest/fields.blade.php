@php
    $prefix = $restEditing ? 'rest-edit-' : 'rest-create-';
    $mode = old('rest_auth_mode', $restConfig?->auth_mode ?? 'none');
    $source = old('rest_spec_source', $restConfig?->spec_url !== null ? 'url' : ($restConfig?->spec_document !== null ? 'upload' : 'none'));
    $docBinding = $restConfig?->document_auth['bindings'][0] ?? [];
    $docMode = old('rest_doc_auth_mode', $restConfig?->usesApiDocumentAuth() ? 'api_credentials' : ($docBinding['mode'] ?? 'none'));
    $advancedError = collect($errors->keys())->contains(fn ($key) => str_starts_with($key, 'rest_spec_') || str_starts_with($key, 'rest_doc_') || str_starts_with($key, 'rest_reference_') || $key === 'rest_probe_path');
@endphp
<div class="form-stack form-stack-wide" data-rest-fields>
    <p class="field-help">{{ __('Register one HTTP or HTTPS API root. The Gateway appends relative request paths to this root. Saving does not contact the API or grant AI clients access.') }}</p>
    @include('admin.targets.connectors.rest.field', ['name' => 'rest_base_url', 'label' => __('API base URL (HTTP or HTTPS)'), 'type' => 'url', 'value' => old('rest_base_url', $restConfig?->base_url), 'required' => true, 'help' => __('Example: https://api.example.com/v1 with request path /items. A compatible root change can reuse approved saved credentials on the same web origin.')])
    @include('admin.targets.partials.web-tls', ['name' => 'rest_verify_tls', 'urlName' => 'rest_base_url', 'savedUrl' => $restConfig?->base_url, 'verified' => $restConfig?->verify_tls ?? true])
    <div class="field">
        <label for="{{ $prefix }}rest_auth_mode">{{ __('Authentication') }}</label>
        <select name="rest_auth_mode" id="{{ $prefix }}rest_auth_mode" data-rest-auth aria-describedby="{{ $prefix }}rest_auth_mode-help{{ $errors->has('rest_auth_mode') ? ' '.$prefix.'rest_auth_mode-error' : '' }}" @error('rest_auth_mode') aria-invalid="true" @enderror>
            @foreach(['none' => __('None'), 'bearer' => __('Bearer token'), 'basic' => __('Basic authentication'), 'api_key' => __('API key'), 'user_oauth' => __('OAuth — personal account'), 'client_credentials' => __('OAuth — service client')] as $value => $label)
                <option value="{{ $value }}" @selected($mode === $value)>{{ $label }}</option>
            @endforeach
        </select>
        <p class="field-help" id="{{ $prefix }}rest_auth_mode-help">{{ __('Select the authentication required by the provider. Credential values are encrypted and never shown again.') }}</p>
        @error('rest_auth_mode')<p class="field-error" id="{{ $prefix }}rest_auth_mode-error" role="alert">{{ $message }}</p>@enderror
    </div>
    <div class="form-grid" data-rest-auth-for="api_key">
        <div class="field">
            <label for="{{ $prefix }}rest_key_location">{{ __('API key location') }}</label>
            <select name="rest_key_location" id="{{ $prefix }}rest_key_location">
                @foreach(['header' => __('Header'), 'query' => __('Query parameter'), 'cookie' => __('Cookie')] as $value => $label)
                    <option value="{{ $value }}" @selected(old('rest_key_location', $restConfig?->auth_options['location'] ?? 'header') === $value)>{{ $label }}</option>
                @endforeach
            </select>
            @error('rest_key_location')<p class="field-error" role="alert">{{ $message }}</p>@enderror
        </div>
        @include('admin.targets.connectors.rest.field', ['name' => 'rest_key_name', 'label' => __('API key name'), 'type' => 'text', 'value' => old('rest_key_name', $restConfig?->auth_options['name'] ?? null), 'required' => false, 'help' => __('Exact provider-defined header, query parameter or cookie name.')])
    </div>
    <div class="form-stack form-stack-wide" data-rest-auth-for="bearer basic api_key">
        <div class="form-grid form-grid-conditional">
            <div class="form-grid-cell" data-rest-auth-for="basic">
                @include('admin.targets.connectors.rest.field', ['name' => 'rest_auth_username', 'label' => __('Basic authentication username'), 'type' => 'text', 'value' => null, 'required' => false, 'help' => $restEditing && $restHasCredential ? __('Leave blank to keep the saved username for the same authentication account.') : __('Enter the provider username.')])
            </div>
            <div class="form-grid-cell">
                @include('admin.targets.connectors.rest.field', ['name' => 'rest_auth_secret', 'label' => __('Credential value'), 'type' => 'password', 'value' => null, 'required' => false, 'help' => $restEditing && $restHasCredential ? __('Leave blank to keep the saved primary credential. Enter a new value only to replace it.') : __('Enter the token, password or key value required by the provider.')])
            </div>
        </div>
        @if($restEditing)
            @include('admin.targets.partials.reuse-saved-credential', ['hasCredential' => $restHasCredential, 'reuseId' => 'rest-reuse-auth', 'reuseHelp' => __('Keep compatible saved values when changing the API path or authentication fields on the same web origin. A different origin or authentication method requires its own primary credential.')])
        @endif
        <details class="target-help-details" @if(collect($errors->keys())->contains(fn ($key) => str_starts_with($key, 'rest_extra_auth') || str_starts_with($key, 'rest_saved_auth'))) open @endif>
            <summary>{{ __('Additional authentication bindings (optional)') }}</summary>
            <p class="field-help">{{ __('For providers requiring more than one credential, add each extra binding. Existing values are never displayed.') }}</p>
            @if($restEditing && $restHasCredential)
                <p class="field-help">{{ __('Saved additional credentials are kept unless you replace or explicitly remove them.') }}</p>
                @if($restBindingsUnavailable ?? false)
                    <p class="field-error" role="alert">{{ __('The saved authentication bindings could not be read. Credential edits will not overwrite an unverifiable set.') }}</p>
                @endif
                @foreach(array_slice($restSavedBindings ?? [], 1, null, true) as $savedIndex => $savedBinding)
                    @include('admin.targets.connectors.rest.saved-binding', ['index' => $savedIndex, 'binding' => $savedBinding])
                @endforeach
                @error('rest_saved_auth')<p class="field-error" role="alert">{{ $message }}</p>@enderror
                @foreach($errors->get('rest_saved_auth.*') as $messages)
                    @foreach($messages as $message)<p class="field-error" role="alert">{{ $message }}</p>@endforeach
                @endforeach
            @endif
            <div class="form-stack" data-rest-extra-list>
                @include('admin.targets.connectors.rest.extra-binding', ['index' => '0'])
            </div>
            <template data-rest-extra-template>
                @include('admin.targets.connectors.rest.extra-binding', ['index' => '__INDEX__'])
            </template>
            <button class="button button-secondary" type="button" data-rest-add hidden>{{ __('Add another binding') }}</button>
            @foreach($errors->get('rest_extra_auth.*') as $messages)
                @foreach($messages as $message)<p class="field-error" role="alert">{{ $message }}</p>@endforeach
            @endforeach
            @error('rest_extra_auth')<p class="field-error" role="alert">{{ $message }}</p>@enderror
        </details>
    </div>
    <p class="field-help" data-rest-auth-for="user_oauth client_credentials">{{ __('After saving the Target, configure the registered OAuth provider and client. Personal accounts are linked separately; service tokens belong to the Target.') }}</p>
    <details class="target-help-details" @if($advancedError) open @endif>
        <summary>{{ __('OpenAPI description and connection verification (optional)') }}</summary>
        <div class="form-grid form-grid-conditional">
            <div class="field">
                <label for="{{ $prefix }}rest_spec_source">{{ __('OpenAPI source') }}</label>
                <select name="rest_spec_source" id="{{ $prefix }}rest_spec_source" data-rest-spec>
                    @foreach(['none' => __('No description'), 'url' => __('HTTP or HTTPS URL'), 'upload' => __('Upload JSON, YAML or ZIP')] as $value => $label)
                        <option value="{{ $value }}" @selected($source === $value)>{{ $label }}</option>
                    @endforeach
                </select>
                <p class="field-help">{{ __('The optional description helps discover operations. It never selects the API destination or changes permissions.') }}</p>
                @error('rest_spec_source')<p class="field-error" role="alert">{{ $message }}</p>@enderror
            </div>
            <div class="field" data-rest-spec-for="url">
                <label for="{{ $prefix }}rest_doc_auth_mode">{{ __('Document authentication') }}</label>
                <select name="rest_doc_auth_mode" id="{{ $prefix }}rest_doc_auth_mode" data-rest-doc-auth>
                    @foreach(['none' => __('None'), 'api_credentials' => __('Reuse API credentials'), 'bearer' => __('Bearer token'), 'basic' => __('Basic authentication'), 'api_key' => __('API key')] as $value => $label)
                        <option value="{{ $value }}" @selected($docMode === $value)>{{ $label }}</option>
                    @endforeach
                </select>
                <p class="field-help">{{ __('Choose no authentication, reuse the API credential for this exact description URL on the API origin, or configure separate document authentication.') }}</p>
                @error('rest_doc_auth_mode')<p class="field-error" role="alert">{{ $message }}</p>@enderror
            </div>
        </div>
        <div class="form-stack form-stack-wide" data-rest-spec-for="url">
            @include('admin.targets.connectors.rest.field', ['name' => 'rest_spec_url', 'label' => __('Description URL'), 'type' => 'url', 'value' => old('rest_spec_url', $restConfig?->spec_url), 'required' => false, 'help' => __('Fetched on demand with the selected document authentication. Reused API credentials are not forwarded to references.')])
            @include('admin.targets.partials.web-tls', ['name' => 'rest_spec_verify_tls', 'urlName' => 'rest_spec_url', 'savedUrl' => $restConfig?->spec_url, 'verified' => $restConfig?->spec_verify_tls ?? true, 'apiField' => 'rest_base_url'])
            <div class="form-grid" data-rest-doc-for="api_key">
                <div class="field">
                    <label for="{{ $prefix }}rest_doc_key_location">{{ __('Document key location') }}</label>
                    <select id="{{ $prefix }}rest_doc_key_location" name="rest_doc_key_location">
                        @foreach(['header' => __('Header'), 'query' => __('Query parameter'), 'cookie' => __('Cookie')] as $value => $label)
                            <option value="{{ $value }}" @selected(old('rest_doc_key_location', $docBinding['location'] ?? 'header') === $value)>{{ $label }}</option>
                        @endforeach
                    </select>
                    @error('rest_doc_key_location')<p class="field-error" role="alert">{{ $message }}</p>@enderror
                </div>
                @include('admin.targets.connectors.rest.field', ['name' => 'rest_doc_key_name', 'label' => __('Document key name'), 'type' => 'text', 'value' => old('rest_doc_key_name', $docBinding['name'] ?? null), 'required' => false, 'help' => __('Exact provider-defined name.')])
            </div>
            <div class="form-grid form-grid-conditional" data-rest-doc-for="bearer basic api_key">
                <div class="form-grid-cell" data-rest-doc-for="basic">
                    @include('admin.targets.connectors.rest.field', ['name' => 'rest_doc_auth_username', 'label' => __('Document username'), 'type' => 'text', 'value' => null, 'required' => false, 'help' => __('Leave blank to retain the saved document username for the same account.')])
                </div>
                <div class="form-grid-cell">
                    @include('admin.targets.connectors.rest.field', ['name' => 'rest_doc_auth_secret', 'label' => __('Document credential value'), 'type' => 'password', 'value' => null, 'required' => false, 'help' => $restEditing && $docBinding !== [] ? __('Leave blank to retain the credential for the same origin and authentication settings.') : __('Enter the separate document credential.')])
                </div>
            </div>
            @if($restEditing && in_array($docBinding['mode'] ?? null, ['bearer', 'basic', 'api_key'], true))
                <div data-rest-doc-for="{{ $docBinding['mode'] }}">
                    @include('admin.targets.partials.reuse-saved-credential', [
                        'hasCredential' => true,
                        'reuseId' => 'rest-reuse-document-auth',
                        'reuseField' => 'rest_doc_reuse_saved_credential',
                        'reuseLabel' => __('Reuse saved document credential'),
                        'reuseHelp' => __('Use the saved separate document value for compatible field changes on the same web origin and authentication method. This choice is independent of API credentials.'),
                    ])
                </div>
            @endif
        </div>
        <div class="field" data-rest-spec-for="upload">
            <label for="{{ $prefix }}rest_spec_file">{{ __('OpenAPI file') }}</label>
            <input type="file" name="rest_spec_file" id="{{ $prefix }}rest_spec_file" accept=".json,.yaml,.yml,.zip,application/json,application/yaml,text/yaml,application/zip" aria-describedby="{{ $prefix }}rest_spec_file-help{{ $errors->has('rest_spec_file') ? ' '.$prefix.'rest_spec_file-error' : '' }}" @error('rest_spec_file') aria-invalid="true" @enderror>
            <p id="{{ $prefix }}rest_spec_file-help" class="field-help">{{ $restConfig?->spec_document !== null ? __('An uploaded description is saved. Choose a new file only to replace it.') : __('Select an OpenAPI document or a ZIP containing its referenced JSON and YAML files.') }}</p>
            @error('rest_spec_file')<p class="field-error" id="{{ $prefix }}rest_spec_file-error" role="alert">{{ $message }}</p>@enderror
        </div>
        <div class="form-stack form-stack-wide" data-rest-spec-for="upload">
            @include('admin.targets.connectors.rest.field', ['name' => 'rest_spec_entry', 'label' => __('Root document inside ZIP (optional)'), 'type' => 'text', 'value' => old('rest_spec_entry', $restConfig?->spec_entrypoint), 'required' => false, 'help' => __('Leave empty to detect the only OpenAPI root automatically, or enter its relative archive path.')])
        </div>
        <div data-rest-spec-for="url upload">
            @include('admin.targets.partials.openapi-timeout', ['id' => $prefix.'rest_spec_timeout', 'name' => 'rest_spec_timeout', 'seconds' => $restConfig?->openapi_timeout_seconds])
        </div>
        <div class="field">
            <label for="{{ $prefix }}rest_reference_origins">{{ __('Additional document origins') }}</label>
            <textarea id="{{ $prefix }}rest_reference_origins" name="rest_reference_origins" rows="3" aria-describedby="{{ $prefix }}rest_reference_origins-help">{{ old('rest_reference_origins', implode("\n", $restConfig?->reference_origins ?? [])) }}</textarea>
            <p class="field-help" id="{{ $prefix }}rest_reference_origins-help">{{ __('One web origin per line for explicitly allowed external description references. API credentials are not forwarded.') }}</p>
            @error('rest_reference_origins')<p class="field-error" role="alert">{{ $message }}</p>@enderror
        </div>
        @include('admin.targets.connectors.rest.field', ['name' => 'rest_probe_path', 'label' => __('Read-only GET verification path'), 'type' => 'text', 'value' => old('rest_probe_path', $restConfig?->probe_path), 'required' => false, 'help' => __('Optional known safe GET path beginning with /, including any fixed routing query. Use credential fields for secrets. Without a probe you can still check endpoint reachability and send independently authorized API requests.')])
    </details>
    @include('admin.targets.connectors.rest.field', ['name' => 'current_password', 'label' => __('Your current Gateway password'), 'type' => 'password', 'value' => null, 'required' => true, 'help' => __('Confirms the Gateway settings change. Your password is never sent to the provider.')])
</div>
