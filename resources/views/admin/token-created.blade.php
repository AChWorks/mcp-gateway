@extends('admin.layout')
@section('title', __('Token created'))
@section('content')
<section class="panel panel-wide" aria-labelledby="created-title">
    <h1 id="created-title">{{ __('Token created for :client', ['client' => $label]) }}</h1>
    <p class="muted">{{ __('Token reference') }} <code dir="ltr">{{ $reference }}</code></p>
    <div class="form-stack">
        <div class="field">
            <label for="bearer">{{ __('Bearer token') }}</label>
            <textarea id="bearer" rows="7" readonly dir="ltr" autocomplete="off" spellcheck="false" aria-describedby="token-help">{{ $bearer }}</textarea>
            <p class="field-help" id="token-help">{{ __('Copy this value now. You cannot retrieve it later. Paste only the value in a Bearer token field. For a custom Authorization header, prefix it with Bearer and a space.') }}</p>
        </div>
        <div><a class="button" href="{{ route('admin.connection') }}">{{ __('Done') }}</a></div>
    </div>
</section>
@endsection
