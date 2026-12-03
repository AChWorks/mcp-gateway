@if($genericMcpConfig !== null)
    <dt>{{ __('Transport') }}</dt><dd>{{ __(match ($genericMcpConfig->transport) {
        'ssh_subsystem' => 'SSH — Subsystem', 'ssh_stdio' => 'SSH — Native stdio', 'ssh_http' => 'SSH — Private HTTP', default => 'Public HTTPS',
    }) }}</dd>
    @if($genericMcpConfig->isPrivate())
        <dt>{{ __('SSH Target') }}</dt><dd>{{ $genericMcpParentLabel ?? __('Registered SSH service') }}</dd>
        <dt>{{ __('Private service binding') }}</dt><dd>{{ $genericMcpBindingProblem === null ? __('Current') : __('Unavailable: :reason', ['reason' => $genericMcpBindingProblem]) }}</dd>
    @endif
    @if($genericMcpConfig->endpoint_url !== '')
        <dt>{{ __('MCP endpoint URL') }}</dt><dd><code dir="ltr">{{ $genericMcpConfig->endpoint_url }}</code></dd>
    @endif
    <dt>{{ __('Authentication') }}</dt><dd>{{ __(match($genericMcpConfig->auth_mode) { 'bearer' => 'Bearer token', 'user_oauth' => 'User OAuth', default => 'None' }) }}</dd>
    @if($genericMcpConfig->auth_mode === 'bearer')
        <dt>{{ __('Stored token') }}</dt><dd>{{ $genericMcpHasCredential ? __('Encrypted token stored') : __('No token stored') }}</dd>
    @endif
@endif
