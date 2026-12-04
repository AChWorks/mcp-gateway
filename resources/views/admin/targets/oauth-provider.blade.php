@extends('admin.layout')

@section('title', __('OAuth provider settings'))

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
<section class="panel panel-wide" aria-labelledby="provider-title">
    <h2 id="provider-title">{{ __('Provider connection') }}</h2>
    <dl class="detail-list">
        <dt>{{ __('Configuration') }}</dt><dd>{{ __(match ($profileSummary['state']) {
            'ready' => 'Configured', 'registration_pending' => 'Dynamic registration unconfirmed',
            'registration_not_sent' => 'Registration not sent', default => 'Not configured',
        }) }}</dd>
        <dt>{{ __('Route') }}</dt><dd>{{ ucfirst($target->transportKind()) }}</dd>
        @if($profileSummary['issuer'])
            <dt>{{ __('Saved issuer') }}</dt><dd><code dir="ltr">{{ $profileSummary['issuer'] }}</code></dd>
        @endif
    </dl>
    <p class="field-help">{{ __('Discover the authorization server from the registered MCP endpoint. Review the resource and client registration before saving. This does not link any user account or run a tool.') }}</p>
    <form method="post" action="{{ route('admin.targets.oauth-provider.discover', ['target' => $target->target_id]) }}">
        @csrf
        <button type="submit" class="button button-primary">{{ __('Discover provider') }}</button>
    </form>
    @if($target->operations_paused)
        <p class="field-help">{{ __('Target operations are paused. Provider setup remains available; catalog and tool calls remain paused.') }}</p>
    @endif
</section>
@if($candidate !== null && (!isset($candidate['provider']) || count($candidate['issuers']) > 1))
    <section class="panel panel-wide" aria-labelledby="issuer-selection-title">
        <h2 id="issuer-selection-title">{{ __('Select authorization server') }}</h2>
        <p class="field-help">{{ __('Choose the advertised authorization server you intend to trust.') }}</p>
        <form class="form-stack form-stack-wide" method="post" action="{{ route('admin.targets.oauth-provider.discover', ['target' => $target->target_id]) }}">
            @csrf
            <div class="field">
                <label for="oauth-issuer">{{ __('Authorization server') }}</label>
                <select id="oauth-issuer" name="issuer" required>
                    @foreach($candidate['issuers'] as $issuer)
                        <option value="{{ $issuer }}" @selected(($candidate['issuer'] ?? $profileSummary['issuer']) === $issuer)>{{ $issuer }}</option>
                    @endforeach
                </select>
            </div>
            <button class="button button-primary" type="submit">{{ __('Review provider') }}</button>
        </form>
    </section>
@endif
@if(isset($candidate['provider']))
    @php
        $provider = $candidate['provider'];
        $methods = array_values(array_intersect(['none', 'private_key_jwt', 'client_secret_basic', 'client_secret_post'], $provider['token_endpoint_auth_methods_supported']));
        if(!in_array('RS256', $provider['token_endpoint_auth_signing_alg_values_supported'], true)) {
            $methods = array_values(array_diff($methods, ['private_key_jwt']));
        }
        $cimd = $provider['client_id_metadata_document_supported'] && array_intersect(['none','private_key_jwt'], $methods) !== [];
        $dcr = isset($provider['registration_endpoint']) && $methods !== [];
        $urlLabel = static fn (string $url): string => explode('?', $url, 2)[0].(str_contains($url, '?') ? '?…' : '');
    @endphp
    <section class="panel panel-wide" aria-labelledby="provider-review-title">
        <h2 id="provider-review-title">{{ __('Review discovered provider') }}</h2>
        <dl class="detail-list">
            <dt>{{ __('Resource') }}</dt><dd><code dir="ltr">{{ $candidate['resource'] }}</code></dd>
            <dt>{{ __('Authorization server') }}</dt><dd><code dir="ltr">{{ $candidate['issuer'] }}</code></dd>
            <dt>{{ __('Authorization endpoint') }}</dt><dd><code dir="ltr">{{ $urlLabel($provider['authorization_endpoint']) }}</code></dd>
            <dt>{{ __('Token endpoint') }}</dt><dd><code dir="ltr">{{ $urlLabel($provider['token_endpoint']) }}</code></dd>
            @if(isset($provider['registration_endpoint']))
                <dt>{{ __('Registration endpoint') }}</dt><dd><code dir="ltr">{{ $urlLabel($provider['registration_endpoint']) }}</code></dd>
            @endif
            @if(isset($provider['revocation_endpoint']))
                <dt>{{ __('Revocation endpoint') }}</dt><dd><code dir="ltr">{{ $urlLabel($provider['revocation_endpoint']) }}</code></dd>
            @endif
            <dt>{{ __('Callback URL') }}</dt><dd><code dir="ltr">{{ $candidate['redirect_uri'] }}</code></dd>
            <dt>{{ __('Requested scopes') }}</dt><dd>{{ ($candidate['scopes'] ?? []) === [] ? __('Provider defaults') : implode(' ', $candidate['scopes']) }}</dd>
            <dt>{{ __('Capabilities') }}</dt><dd>PKCE S256 · {{ in_array('refresh_token', $provider['grant_types_supported'], true) ? __('Refresh advertised') : __('Refresh not advertised') }} · {{ isset($provider['revocation_endpoint']) ? __('Revocation advertised') : __('Revocation not advertised') }}</dd>
        </dl>
        <p class="field-help">{{ __('The exact discovered URLs are retained server-side. Query values are hidden. Saving changed provider or route bindings requires affected accounts to reconnect; no other provider receives their old tokens.') }}</p>
        <form class="form-stack form-stack-wide" method="post" action="{{ route('admin.targets.oauth-provider.approve', ['target' => $target->target_id]) }}">
            @csrf
            <input type="hidden" name="review" value="{{ $review }}">
            <div class="field">
                <label for="oauth-registration-mode">{{ __('Client registration') }}</label>
                <select id="oauth-registration-mode" name="mode" required>
                    @if($cimd)<option value="cimd" @selected(old('mode', $profileSummary['mode']) === 'cimd')>{{ __('Automatic — Client ID Metadata Document') }}</option>@endif
                    @if($dcr)<option value="dcr" @selected(old('mode', $profileSummary['mode']) === 'dcr')>{{ __('Dynamic registration (legacy)') }}</option>@endif
                    <option value="pre_registered" @selected(old('mode', $profileSummary['mode']) === 'pre_registered')>{{ __('Pre-registered client') }}</option>
                </select>
                <p class="field-help">{{ __('Use a pre-registered client if you already have one. Otherwise, use a supported automatic registration method.') }}</p>
            </div>
            <details class="target-help-details" @if((!$cimd && !$dcr) || $errors->any() || $profileSummary['mode'] === 'pre_registered') open @endif>
                <summary>{{ __('Advanced OAuth settings') }}</summary>
                <div class="form-grid">
                    <div class="field">
                        <label for="oauth-auth-method">{{ __('Client authentication') }}</label>
                        <select id="oauth-auth-method" name="client_auth_method">
                            <option value="">{{ __('Automatic — use advertised capabilities') }}</option>
                            @foreach($methods as $method)<option value="{{ $method }}" @selected(old('client_auth_method', $profileSummary['method'] ?? null) === $method)>{{ $method }}</option>@endforeach
                        </select>
                    </div>
                    <div class="field">
                        <label for="oauth-client-id">{{ __('Pre-registered client ID') }}</label>
                        <input id="oauth-client-id" name="client_id" type="text" autocomplete="off" dir="ltr" value="{{ old('client_id', $profileSummary['client_id'] ?? '') }}">
                    </div>
                    <div class="field">
                        <label for="oauth-client-secret">{{ __('Client secret (when required)') }}</label>
                        <input id="oauth-client-secret" name="oauth_client_secret" type="password" autocomplete="new-password" dir="ltr">
                        <p class="field-help">{{ ($profileSummary['has_secret'] ?? false) ? __('Leave blank to retain the secret for the same client and authentication method.') : __('Stored encrypted and never displayed after saving.') }}</p>
                    </div>
                    <div class="field">
                        <label for="oauth-assertion-audience">{{ __('Private-key JWT audience') }}</label>
                        <select id="oauth-assertion-audience" name="assertion_audience">
                            <option value="endpoint" @selected(old('assertion_audience', $profileSummary['audience'] ?? 'endpoint') === 'endpoint')>{{ __('Exact token or revocation endpoint') }}</option>
                            <option value="issuer" @selected(old('assertion_audience', $profileSummary['audience'] ?? 'endpoint') === 'issuer')>{{ __('Authorization server issuer') }}</option>
                        </select>
                    </div>
                </div>
            </details>
            <div class="field field-compact">
                <label for="oauth-provider-password">{{ __('Your current Gateway password') }}</label>
                <input id="oauth-provider-password" name="current_password" type="password" maxlength="255" autocomplete="current-password" required data-admin-requires-intent>
            </div>
            <button class="button button-primary" type="submit">{{ __('Save provider configuration') }}</button>
        </form>
    </section>
@elseif($review !== null && $candidate === null)
    <section class="panel panel-wide"><p role="status">{{ __('The provider review expired or is unavailable. Discover the provider again.') }}</p></section>
@endif
@endsection
