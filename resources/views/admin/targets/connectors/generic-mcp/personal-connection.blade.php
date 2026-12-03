<div class="target-subsection" aria-labelledby="your-oauth-connection-title">
    <h3 id="your-oauth-connection-title">{{ __('Your connection') }}</h3>
    <p role="status"><strong>{{ __(match ($oauthStatus['state']) {
        'connected' => 'Connected', 'not_linked' => 'Not linked',
        'refresh_available' => 'Refresh available', 'refresh_pending' => 'Refresh pending or unconfirmed',
        'reconnect_required' => 'Reconnect required', 'additional_scope' => 'Additional permission required',
        'disconnect_pending' => 'Disconnect pending', 'local_cleanup_only' => 'Local disconnect available', default => 'Provider configuration unavailable',
    }) }}</strong></p>
    <p class="field-help">{{ __('Your personal provider authorization is separate from Target permissions, other accounts and AI client access. Automatic refresh is used when available.') }}</p>
    @if($oauthStatus['scopes'] !== [])
        <p class="field-help">{{ __('Additional requested permissions: :scopes', ['scopes' => implode(' ', $oauthStatus['scopes'])]) }}</p>
    @endif
    @if($oauthStatus['scope_details_unknown'] ?? false)
        <p class="field-help">{{ __('The provider rejected an operation but did not specify all required permissions. Check your permissions at the provider and reconnect. Other authorized operations may still work.') }}</p>
    @endif
    @if(!in_array($oauthStatus['state'], ['provider_unavailable', 'local_cleanup_only'], true))
        <div class="filter-actions">
            <form method="post" action="{{ route('admin.targets.oauth-account.link', ['target' => $target->target_id]) }}">
                @csrf
                <button type="submit" class="button {{ $oauthStatus['state'] === 'connected' ? 'button-secondary' : 'button-primary' }}">{{ $oauthStatus['linked'] ? ($oauthStatus['state'] === 'additional_scope' && !($oauthStatus['scope_details_unknown'] ?? false) ? __('Grant additional permission') : __('Reconnect')) : __('Link account') }}</button>
            </form>
            @if($oauthStatus['linked'] && ($oauthTestAvailable ?? true))
                <form method="post" action="{{ route('admin.targets.oauth-account.test', ['target' => $target->target_id]) }}">
                    @csrf
                    <button type="submit" class="button button-secondary" @disabled($target->operations_paused)>{{ __('Test my connection') }}</button>
                </form>
            @endif
        </div>
    @endif
    @if($oauthStatus['has_local_state'])
        <details class="target-help-details">
            <summary>{{ __('Disconnect') }}</summary>
            <p class="field-help">{{ __('Disconnecting stops Gateway use of your account. Remote revocation is attempted when supported. Other users are not affected.') }}</p>
            <form class="form-stack" method="post" action="{{ route('admin.targets.oauth-account.disconnect', ['target' => $target->target_id]) }}">
                @csrf
                <label class="target-trust-confirmation"><input type="checkbox" name="confirm_disconnect" value="yes" required> <span>{{ __('Disconnect my personal account') }}</span></label>
                <div class="filter-actions"><button type="submit" class="button button-danger">{{ __('Disconnect') }}</button></div>
            </form>
        </details>
    @endif
</div>
