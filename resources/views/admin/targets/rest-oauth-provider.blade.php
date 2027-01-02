@extends('admin.layout')
@section('title', __('REST OAuth provider settings'))
@section('form-page', '1')
@section('content')
<div class="page-heading">
    <div>
        <div class="eyebrow">{{ __('Connection settings') }}</div>
        <h1>{{ __('OAuth provider settings') }}</h1>
        <p class="muted">{{ $target->display_name }} · {{ $target->target_id }}</p>
    </div>
    <a href="{{ route('admin.targets.show', ['target' => $target->target_id]) }}">{{ __('Back to Target') }}</a>
</div>
<section class="panel panel-wide" aria-labelledby="provider-status">
    <h2 id="provider-status">{{ __('Provider connection') }}</h2>
    <dl class="detail-list">
        <dt>{{ __('Configuration') }}</dt><dd>{{ $summary['ready'] ? __('Configured') : __('Not configured') }}</dd>
        <dt>{{ __('Grant type') }}</dt><dd>{{ $mode === 'user_oauth' ? __('Personal authorization code (PKCE)') : __('Target-owned client credentials') }}</dd>
        <dt>{{ __('Route') }}</dt><dd>{{ ucfirst($target->transportKind()) }}</dd>
        @if($summary['callback'] && $mode === 'user_oauth')
            <dt>{{ __('Callback URL') }}</dt><dd><code dir="ltr">{{ $summary['callback'] }}</code></dd>
        @endif
    </dl>
    <p class="field-help">{{ __('Discover the explicitly selected issuer or enter the provider endpoints manually. Review exact endpoints and register the Gateway client at the provider. Saving never links an account or executes an API operation.') }}</p>
    <form method="post" class="form-stack form-stack-wide" action="{{ route('admin.targets.rest-oauth-provider.discover', ['target' => $target->target_id]) }}">
        @csrf
        <div class="field">
            <label for="rest-discovery-issuer">{{ __('Authorization server issuer') }}</label>
            <input type="url" id="rest-discovery-issuer" name="issuer" required dir="ltr" value="{{ $summary['issuer'] }}">
        </div>
        <div class="filter-actions"><button class="button button-secondary" type="submit">{{ __('Discover provider') }}</button></div>
    </form>
</section>
<section class="panel panel-wide" aria-labelledby="provider-config">
    <h2 id="provider-config">{{ $review ? __('Review discovered provider') : __('Manual provider configuration') }}</h2>
    @if($review)
        <dl class="detail-list">
            @foreach(['authorization_endpoint' => __('Authorization endpoint'), 'token_endpoint' => __('Token endpoint'), 'revocation_endpoint' => __('Revocation endpoint')] as $field => $label)
                @if($summary[$field] !== '')<dt>{{ $label }}</dt><dd><code dir="ltr">{{ $summary[$field] }}</code></dd>@endif
            @endforeach
        </dl>
        <p class="field-help">{{ __('The exact discovered endpoints are retained server-side; query values are hidden.') }}</p>
    @elseif($mode === 'client_credentials')
        <p class="field-help">{{ __('Enter the documented issuer and token endpoint. Use the registered client ID and the client authentication method configured at the provider.') }}</p>
    @else
        <p class="field-help">{{ __('Enter the documented provider endpoints. Manual authorization-code setup requires PKCE S256 support. To determine the issuer-bound callback URL, discover the issuer or save its provider configuration, then register that callback at the provider.') }}</p>
    @endif
    @php($prefix = 'rest-oauth-')
    <form method="post" class="form-stack form-stack-wide" action="{{ route('admin.targets.rest-oauth-provider.approve', ['target' => $target->target_id]) }}">
        @csrf
        <input type="hidden" name="revision" value="{{ $revision }}">
        @if($review)
            <input type="hidden" name="review" value="{{ $review }}">
            <input type="hidden" name="issuer" value="{{ $summary['issuer'] }}">
        @else
            @include('admin.targets.connectors.rest.field', ['name' => 'issuer', 'label' => __('Authorization server issuer'), 'type' => 'url', 'value' => $summary['issuer'], 'required' => true, 'help' => __('Exact authorization server issuer URL.')])
            @if($mode === 'user_oauth')
                @include('admin.targets.connectors.rest.field', ['name' => 'authorization_endpoint', 'label' => __('Authorization endpoint'), 'type' => 'url', 'value' => $summary['authorization_endpoint_draft'], 'required' => true, 'help' => __('Provider authorization URL.')])
            @endif
            @include('admin.targets.connectors.rest.field', ['name' => 'token_endpoint', 'label' => __('Token endpoint'), 'type' => 'url', 'value' => $summary['token_endpoint_draft'], 'required' => true, 'help' => __('Provider token exchange URL.')])
            @if($mode === 'user_oauth')
                @include('admin.targets.connectors.rest.field', ['name' => 'revocation_endpoint', 'label' => __('Revocation endpoint (optional)'), 'type' => 'url', 'value' => $summary['revocation_endpoint_draft'], 'required' => false, 'help' => __('Leave empty if the provider does not support token revocation.')])
                <label class="target-trust-confirmation"><input type="checkbox" name="issuer_response" value="yes" @checked($summary['issuer_response'])> <span>{{ __('Provider returns issuer in authorization response (RFC 9207)') }}</span></label>
            @endif
        @endif
        <div class="form-grid">
            @include('admin.targets.connectors.rest.field', ['name' => 'client_id', 'label' => __('Registered client ID'), 'type' => 'text', 'value' => $summary['client_id'], 'required' => true, 'help' => __('The client registration created at the provider.')])
            <div class="field">
                <label for="rest-oauth-client-auth">{{ __('Client authentication') }}</label>
                <select id="rest-oauth-client-auth" name="client_auth_method" required>
                    @foreach($mode === 'user_oauth' ? ['none','client_secret_basic','client_secret_post','private_key_jwt'] : ['client_secret_basic','client_secret_post','private_key_jwt'] as $method)
                        <option value="{{ $method }}" @selected($summary['auth_method'] === $method)>{{ $method }}</option>
                    @endforeach
                </select>
            </div>
        </div>
        @include('admin.targets.connectors.rest.field', ['name' => 'oauth_client_secret', 'label' => __('Client secret (when required)'), 'type' => 'password', 'value' => null, 'required' => false, 'help' => $summary['has_secret'] ? __('Leave blank to retain the secret only for the same registered client and token endpoint.') : __('Stored encrypted and never shown after saving.')])
        @include('admin.targets.connectors.rest.field', ['name' => 'scopes', 'label' => __('Requested scopes'), 'type' => 'text', 'value' => $summary['scopes'], 'required' => false, 'help' => __('Space-separated provider scopes. Leave empty for provider defaults.')])
        <details class="target-help-details">
            <summary>{{ __('Advanced OAuth parameters') }}</summary>
            @include('admin.targets.connectors.rest.field', ['name' => 'resource_indicator', 'label' => __('Resource indicator (optional)'), 'type' => 'text', 'value' => $summary['resource_indicator'], 'required' => false, 'help' => __('Send only if required by the provider. It does not change the registered API destination.')])
            <div class="field">
                <label for="rest-oauth-audience">{{ __('Private-key JWT audience') }}</label>
                <select id="rest-oauth-audience" name="assertion_audience">
                    <option value="endpoint" @selected($summary['assertion_audience'] === 'endpoint')>{{ __('Exact token or revocation endpoint') }}</option>
                    <option value="issuer" @selected($summary['assertion_audience'] === 'issuer')>{{ __('Authorization server issuer') }}</option>
                </select>
            </div>
        </details>
        @include('admin.targets.connectors.rest.field', ['name' => 'current_password', 'label' => __('Your current Gateway password'), 'type' => 'password', 'value' => null, 'required' => true, 'help' => __('Confirms the Gateway settings change; never sent to the provider.')])
        <button type="submit" class="button button-primary">{{ __('Save provider configuration') }}</button>
    </form>
</section>
@endsection
