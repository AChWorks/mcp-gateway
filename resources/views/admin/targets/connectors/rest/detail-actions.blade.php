@if($restConfig !== null)
    @php($restCanVerify = ($restHasCredential || $restConfig->auth_mode === 'none' || ($restConfig->auth_mode === 'client_credentials' && $restOAuthReady)) && $restConfig->probe_path !== null)
    @if(in_array($restConfig->auth_mode, ['user_oauth','client_credentials'], true))
        @can('targets.configure', $target)
            <p class="field-help"><a href="{{ route('admin.targets.rest-oauth-provider', ['target' => $target->target_id]) }}">{{ __('OAuth provider settings') }}</a></p>
        @endcan
    @endif
    @if($restPersonalAvailable)
        <p class="field-help"><a href="{{ route('admin.targets.oauth-account', ['target' => $target->target_id]) }}">{{ __('Your connection') }}</a></p>
    @endif
    <div class="target-subsection" aria-labelledby="rest-check-title">
        <h3 id="rest-check-title">{{ __('Connection checks') }}</h3>
        <p class="field-help" id="rest-check-help">{{ __('HEAD checks the registered endpoint without authentication. A separate GET uses the configured authentication and probe path. Neither check grants operation permissions.') }}</p>
        @can('targets.test', $target)
            <div class="filter-actions">
                <form method="post" action="{{ route('admin.targets.test', ['target' => $target->target_id]) }}" aria-describedby="rest-check-help">
                    @csrf
                    <input type="hidden" name="rest_check" value="endpoint">
                    <button class="button button-secondary" type="submit" @disabled($target->operations_paused)>{{ str_starts_with($restConfig->base_url, 'http://') ? __('Check HTTP endpoint (no credential)') : __('Check HTTPS endpoint (no credential)') }}</button>
                </form>
                @if($restCanVerify)
                    <form method="post" action="{{ route('admin.targets.test', ['target' => $target->target_id]) }}" aria-describedby="rest-check-help">
                        @csrf
                        <input type="hidden" name="rest_check" value="authenticated">
                        <button class="button button-primary" type="submit" @disabled($target->operations_paused)>{{ __('Verify configured GET request') }}</button>
                    </form>
                @endif
            </div>
        @endcan
        @if($target->operations_paused)
            <p class="field-help" role="status">{{ __('Resume Target operations before running a connection check.') }}</p>
        @elseif(!$restCanVerify && $restConfig->auth_mode !== 'user_oauth')
            <p class="field-help" role="status">{{ __('An optional GET probe or its required credentials are not configured.') }}
                @can('targets.configure', $target)
                    <a href="{{ route('admin.targets.edit', ['target' => $target->target_id, 'section' => 'api-connection']).'#target-connection-settings' }}">{{ __('Open advanced connection settings') }}</a>
                @endcan
            </p>
        @endif
        @can('rest.api.inspect', $target)
            <p class="field-help"><a href="{{ route('admin.discovery.index', ['view' => 'operations', 'target_id' => $target->target_id]) }}">{{ __('Discover API operations') }}</a></p>
        @endcan
    </div>
    @if($restHasCredential || $restHasServiceProfile)
        @can('targets.disconnect', $target)
            <details class="target-help-details">
                <summary>{{ __('Remove stored credentials (advanced)') }}</summary>
                <p class="field-help">{{ __('Deletes the Gateway copy of the credential set, including any saved service OAuth registration and token. It does not revoke credentials at the remote provider. Configure new credentials to use this authentication again.') }}</p>
                <form method="post" action="{{ route('admin.targets.disconnect', ['target' => $target->target_id]) }}">
                    @csrf
                    <button type="submit" class="button button-secondary">{{ __('Delete stored REST credentials') }}</button>
                </form>
            </details>
        @endcan
    @endif
@else
    <p class="field-help">{{ __('REST connection configuration is unavailable.') }}</p>
@endif
