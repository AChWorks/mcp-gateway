@if($genericMcpConfig !== null)
    <p class="field-help">{{ __('Use targets-list to locate this Target, mcp-tools-list and mcp-tool-detail to discover tools, and mcp-tool-call to execute an authorized tool. The remote catalog may change independently of Gateway.') }}</p>
    @if($genericMcpConfig->auth_mode !== 'user_oauth')
    @can('targets.disconnect', $target)
        @if($genericMcpHasCredential || $target->connection_state === \App\Domain\Targets\TargetConnectionState::Connected)
            <details class="target-help-details">
                <summary>{{ __('Disconnect MCP Target (advanced)') }}</summary>
                <p class="field-help">{{ __('Disconnect clears the verified connection and removes any stored bearer token from Gateway. It does not revoke the remote token or undo already-dispatched tool effects.') }}</p>
                <form method="post" action="{{ route('admin.targets.disconnect', ['target' => $target->target_id]) }}">
                    @csrf
                    <button class="button button-secondary" type="submit">{{ __('Disconnect MCP Target') }}</button>
                </form>
            </details>
        @endif
    @endcan
    @endif
@endif
