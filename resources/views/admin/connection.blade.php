@extends('admin.layout')

@section('title', __('Connection information'))

@section('content')
<div class="page-heading">
    <div>
        <div class="eyebrow">{{ __('Gateway') }}</div>
        <h1 id="connection-title">{{ __('Connection information') }}</h1>
        <p class="muted reading-width">{{ __('Use the MCP endpoint as the remote server URL. OAuth discovery is published automatically through the metadata endpoints below.') }}</p>
    </div>
    <a href="{{ route('admin.dashboard') }}">{{ __('Back to administration') }}</a>
</div>

<section class="panel panel-wide" aria-labelledby="connection-details-title">
    <h2 id="connection-details-title">{{ __('Client setup endpoints') }}</h2>
    <dl class="summary-list">
        <div>
            <dt>{{ __('Gateway MCP endpoint') }}</dt>
            <dd><code dir="ltr">{{ config('oauth.resource') }}</code></dd>
        </div>
        <div>
            <dt>{{ __('Protected resource metadata') }}</dt>
            <dd><code dir="ltr">{{ rtrim((string) config('oauth.issuer'), '/').'/.well-known/oauth-protected-resource/mcp' }}</code></dd>
        </div>
        <div>
            <dt>{{ __('Authorization server metadata') }}</dt>
            <dd><code dir="ltr">{{ rtrim((string) config('oauth.issuer'), '/').'/.well-known/oauth-authorization-server' }}</code></dd>
        </div>
        <div>
            <dt>{{ __('Gateway OAuth client metadata') }}</dt>
            <dd><code dir="ltr">{{ config('bridge.client.id') }}</code></dd>
            <dd class="muted">{{ __('Approve or configure this client metadata URL in WP AI Bridge when connecting the Gateway.') }}</dd>
        </div>
        <div>
            <dt>{{ __('Required MCP scope') }}</dt>
            <dd dir="ltr"><code>{{ config('oauth.scope') }}</code></dd>
        </div>
    </dl>

</section>

@if ($canIssue || $personalTokens->isNotEmpty())
<section class="panel panel-wide" aria-labelledby="personal-title">
    <h2 id="personal-title">{{ __('Personal MCP tokens') }}</h2>
    <p class="muted reading-width">{{ __('Use a separate token for each trusted client that cannot sign in with OAuth. Anyone with a token can use your current AI permissions until it expires or you revoke it.') }}</p>
    @if ($canIssue)
        <form class="form-stack" method="post" action="{{ route('admin.tokens.store') }}">
            @csrf
            <div class="form-grid">
                <div class="field">
                    <label for="label">{{ __('Client name') }}</label>
                    <input id="label" name="label" type="text" required maxlength="100" value="{{ old('label') }}" autocomplete="off" @error('label') aria-invalid="true" aria-describedby="label-error" @enderror>
                    @error('label')<p class="field-error" id="label-error" role="alert">{{ $message }}</p>@enderror
                </div>
                <div class="field">
                    <label for="lifetime">{{ __('Expires in') }}</label>
                    <select id="lifetime" name="lifetime" required @error('lifetime') aria-invalid="true" aria-describedby="expiry-error" @enderror>
                        <option value="" disabled @selected(! old('lifetime'))>{{ __('Select duration') }}</option>
                        @foreach ($lifetimes as $lifetime)
                            <option value="{{ $lifetime->value }}" @selected(old('lifetime') === $lifetime->value)>{{ $lifetime->label() }}</option>
                        @endforeach
                    </select>
                    @error('lifetime')<p class="field-error" id="expiry-error" role="alert">{{ $message }}</p>@enderror
                </div>
            </div>
            @include('admin.partials.token-password', ['fieldId' => 'new-token'])
            <div><button type="submit" class="button">{{ __('Create token') }}</button></div>
        </form>
    @endif
    @forelse ($personalTokens as $token)
        <details class="target-help-details" @if (old('form_id') === $token->id) open @endif>
            <summary><bdi>{{ $token->personal_label }}</bdi> · <code dir="ltr">{{ substr($token->id, 0, 12) }}</code> · {{ $token->expires_at === null ? __('Never expires') : __('Expires :date', ['date' => $token->expires_at.' '.config('app.timezone')]) }}</summary>
            <form method="post" class="form-stack" action="{{ route('admin.tokens.destroy', $token->id) }}">
                @csrf
                @method('DELETE')
                @include('admin.partials.token-password', ['fieldId' => $token->id])
                <div><button class="button button-danger" type="submit">{{ __('Revoke token') }}</button></div>
            </form>
        </details>
    @empty
        <p class="muted">{{ __('No personal tokens yet.') }}</p>
    @endforelse
</section>
@endif
@endsection
