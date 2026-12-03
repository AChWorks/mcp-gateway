@if($genericMcpConfig !== null)
    <dt>{{ __('MCP endpoint URL') }}</dt><dd><code dir="ltr">{{ $genericMcpConfig->endpoint_url }}</code></dd>
    <dt>{{ __('Authentication') }}</dt><dd>{{ $genericMcpConfig->auth_mode === 'bearer' ? __('Bearer token') : __('None') }}</dd>
    @if($genericMcpConfig->auth_mode === 'bearer')
        <dt>{{ __('Stored token') }}</dt><dd>{{ $genericMcpHasCredential ? __('Encrypted token stored') : __('No token stored') }}</dd>
    @endif
@endif
