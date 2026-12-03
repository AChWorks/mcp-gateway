@if($restConfig !== null)
    @php($restCanVerify = ($restHasCredential || $restConfig->auth_mode === 'none') && $restConfig->probe_path !== null)
    <div class="target-subsection" aria-labelledby="rest-check-title">
        <h3 id="rest-check-title">{{ __('Connection checks') }}</h3>
        <p class="field-help" id="rest-check-help">{{ __('HEAD checks the registered HTTPS endpoint without authentication. A separate GET uses the configured authentication and probe path. Neither check grants operation permissions.') }}</p>
        @can('targets.test', $target)
            <div class="filter-actions">
                <form method="post" action="{{ route('admin.targets.test', ['target' => $target->target_id]) }}" aria-describedby="rest-check-help">
                    @csrf
                    <input type="hidden" name="rest_check" value="endpoint">
                    <button class="button button-secondary" type="submit" @disabled($target->operations_paused)>{{ __('Check HTTPS endpoint (no credential)') }}</button>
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
        @elseif(!$restCanVerify)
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
    @if($restHasCredential)
        @can('targets.disconnect', $target)
            <details class="target-help-details">
                <summary>{{ __('Remove stored credentials (advanced)') }}</summary>
                <p class="field-help">{{ __('Deletes the Gateway copy of the credential set, not credentials at the remote provider. Add new credentials in connection settings to use this authentication again.') }}</p>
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
