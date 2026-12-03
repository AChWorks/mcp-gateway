@extends('admin.layout')
@section('title', __('Capability details'))
@section('content')
<div class="page-heading">
    <div><div class="eyebrow">{{ __('Discovery') }}</div><h1>{{ __('Capability details') }}</h1>
        <p class="muted">{{ __('Current provider definition. No operation has been executed.') }}</p></div>
    <a class="button button-secondary" href="{{ route('admin.discovery.index', $back) }}">{{ __('Back to results') }}</a>
</div>
<section class="panel panel-wide">
    @if(!($result['ok'] ?? false))
        <p class="alert alert-error" role="alert">{{ __('Capability details are unavailable.') }} <code>{{ is_array($result['error']) ? ($result['error']['code'] ?? 'unavailable') : $result['error'] }}</code></p>
        @if(isset($result['account_connection_url']))<a href="{{ $result['account_connection_url'] }}">{{ __('Manage account connection') }}</a>@endif
    @else
        <h2>{{ $identity['name'] ?? (($identity['method'] ?? '').' '.($identity['path'] ?? '')) }}</h2>
        <p><code>{{ $result['target_id'] }}</code> · {{ $result['connector_type'] }}</p>
        <p class="muted">{{ __('Execution permission is not evaluated by discovery. Use the existing authorized execution tool.') }}</p>
    @endif
    <pre class="operation-result-preview" dir="ltr"><code>{{ json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE) }}</code></pre>
</section>
@endsection
