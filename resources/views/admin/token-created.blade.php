@extends('admin.layout')
@section('title', __('Token created'))
@section('content')
<section class="panel panel-wide" aria-labelledby="created-title">
    <h1 id="created-title">{{ __('Token created') }}</h1>
    <div class="form-stack reading-width">
        <p><strong><bdi>{{ $label }}</bdi></strong> · {{ $expiresAt === null ? __('Never expires') : __('Expires :date', ['date' => $expiresAt]) }}<br>
            <span class="muted">{{ __('Token reference') }} <code dir="ltr">{{ $reference }}</code></span></p>
        <div class="field">
            <label for="bearer">{{ __('Bearer token') }}</label>
            <div class="field-control-actions inline-copy">
                <input id="bearer" type="text" readonly dir="ltr" autocomplete="off" spellcheck="false" aria-describedby="token-help" value="{{ $bearer }}">
                <button type="button" class="button" data-copy-token data-copied="{{ __('Copied') }}" data-manual="{{ __('Copy the selected token manually.') }}">{{ __('Copy') }}</button>
            </div>
            <p class="field-help" id="token-help">{{ __('Copy this token now. It will only be shown once.') }}</p>
            <output role="status" aria-live="polite" data-copy-status-for="bearer"></output>
        </div>
        <div><a class="button button-secondary" href="{{ route('admin.connection') }}">{{ __('Done') }}</a></div>
    </div>
</section>
@endsection
