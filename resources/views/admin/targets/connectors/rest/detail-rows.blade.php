@if($restConfig !== null)
    <dt>{{ __('Registered API root') }}</dt><dd><code class="small-code">{{ $restConfig->base_url }}</code></dd>
    <dt>{{ __('Authentication') }}</dt><dd>{{ match($restConfig->auth_mode) { 'none' => __('None'), 'bearer' => __('Bearer token'), 'basic' => __('Basic authentication'), 'user_oauth' => __('OAuth — personal account'), 'client_credentials' => __('OAuth — service client'), default => __('API key') } }} — {{ $restConfig->auth_mode === 'none' ? __('No credential required') : (in_array($restConfig->auth_mode, ['user_oauth','client_credentials'], true) ? ($restOAuthReady ? __('Provider configured') : __('Provider not configured')) : ($restHasCredential ? __('Encrypted credential stored') : __('Credential not configured'))) }}</dd>
    <dt>{{ __('OpenAPI description') }}</dt><dd>{{ $restConfig->spec_url ?? ($restConfig->spec_document !== null ? __('Uploaded document') : __('Not configured')) }}</dd>
    <dt>{{ __('Read-only GET verification path') }}</dt><dd><code>{{ $restConfig->probe_path ?? __('Not configured') }}</code></dd>
@endif
