@extends('admin.layout')

@section('title', __('Edit Relay configuration'))
@section('form-page', '1')

@section('content')
<div class="page-heading">
    <div>
        <div class="eyebrow">{{ __('Connection Relays') }}</div>
        <h1>{{ $relay->display_name }}</h1>
        <p class="muted reading-width">{{ __('This configuration can contain private credentials. Saving tests a replacement before changing the route for assigned Targets.') }}</p>
    </div>
</div>
<section class="panel panel-wide" aria-labelledby="relay-edit-heading" data-admin-draft-scope>
    <h2 id="relay-edit-heading">{{ __('Edit Relay configuration') }}</h2>
    <form method="post" class="form-stack form-stack-wide" action="{{ route('admin.connection-relays.replace', $relay) }}" autocomplete="off" data-turbo="false" @if ($errors->any()) data-admin-restored-draft @endif>
        @csrf
        @method('PUT')
        <input type="hidden" name="relay_revision" value="{{ $relay->lifecycle_revision }}">
        @include('admin.connection-relays.partials.configuration', ['editing' => true, 'name' => $name ?? $relay->display_name, 'type' => $type ?? (in_array($relay->protocol, ['socks', 'http']) && !str_contains($configuration, '://') ? $relay->protocol : 'auto')])
    </form>
</section>
@endsection
