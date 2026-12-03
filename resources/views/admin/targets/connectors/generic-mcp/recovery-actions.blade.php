@if($genericMcpConfig?->auth_mode === 'user_oauth')
    @can('targets.configure', $target)
        <div class="filter-actions"><a class="button button-secondary" href="{{ route('admin.targets.oauth-provider', ['target' => $target->target_id]) }}">{{ $oauthProviderStatus === 'ready' ? __('Review provider settings') : __('Discover provider') }}</a></div>
    @endcan
@elseif($genericMcpConfig !== null)
    @if($genericMcpConfig->isPrivate() && $genericMcpBindingProblem !== null)
        <p class="field-help" role="status">{{ __('Private MCP service binding unavailable: :reason. Check the registered SSH Target, its route and login, or save an authorized replacement binding.', ['reason' => $genericMcpBindingProblem]) }}
        @can('targets.configure', $target)
            <a href="{{ route('admin.targets.edit', ['target' => $target->target_id, 'section' => 'mcp-connection']).'#target-connection-settings' }}">{{ __('Open connection settings') }}</a>
        @endcan
        </p>
    @endif
    @if($genericMcpConfig->auth_mode === 'bearer' && !$genericMcpHasCredential)
        <p class="field-help" role="status">{{ __('No bearer token is stored. Add a token in Advanced connector connection settings, then test the connection.') }}
            @can('targets.configure', $target)
                <a href="{{ route('admin.targets.edit', ['target' => $target->target_id, 'section' => 'mcp-connection']).'#target-connection-settings' }}">{{ __('Open connection settings') }}</a>
            @endcan
        </p>
    @else
        @can('targets.test', $target)
            <form method="post" action="{{ route('admin.targets.test', ['target' => $target->target_id]) }}">
                @csrf
                <button class="button button-primary" type="submit" @disabled($target->operations_paused)>{{ __('Test connection') }}</button>
            </form>
            <p class="field-help">{{ __('Checks the live tool catalog using the registered authentication and route. No tool is executed.') }}</p>
        @endcan
    @endif
@endif

@if($oauthStatus !== null)
    @include('admin.targets.connectors.generic-mcp.personal-connection')
@endif
