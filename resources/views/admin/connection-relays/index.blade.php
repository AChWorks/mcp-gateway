@extends('admin.layout')

@section('title', __('Connection Relays'))
@section('form-page', '1')

@if ($managed)
    @section('admin-feedback-local', '1')
@endif

@section('content')
@php
    $addingSsh = ($errors->has('relay_id') || old('control_host') || old('relay_id')) && ! old('edit_relay_id');
    $addingConfig = old('relay_type') && ! old('relay_revision');
@endphp
@php($index = route('admin.connection-relays.index', $filters))
<div class="page-heading route-heading">
    <div>
        <div class="eyebrow">{{ __('Connectivity') }}</div>
        <h1>{{ __('Connection Relays') }} <span class="route-count" aria-hidden="true">{{ $relays->count() }}</span></h1>
        <p class="muted">{{ __('Manage shared routes and see which Targets use them.') }}</p>
    </div>
    <div class="action-row">
        @can('targets.create')
            <a class="route-link" href="{{ route('admin.targets.create') }}">{{ __('Add Target') }}</a>
        @endcan
        <a href="#relay-add-heading" class="button button-primary">＋ {{ __('Add Relay') }}</a>
    </div>
</div>

<section class="panel panel-wide route-panel" aria-labelledby="relay-list-heading">
    <h2 class="sr-only" id="relay-list-heading">{{ __('Registered Relays') }}</h2>
    <form method="get" action="{{ route('admin.connection-relays.index') }}" class="route-filters" data-route-filters>
        <div class="route-search">
            @include('admin.route-icon', ['icon' => 'search'])
            <input name="search" aria-label="{{ __('Search Relays') }}" type="search" maxlength="160" placeholder="{{ __('Search by name, protocol or upstream Relay') }}" value="{{ $filters['search'] ?? '' }}">
        </div>
        <select name="protocol" aria-label="{{ __('Protocol') }}">
            <option value="">{{ __('All protocols') }}</option>
            @foreach ($protocols as $label)
                <option @selected(($filters['protocol'] ?? '') === $label)>{{ $label }}</option>
            @endforeach
        </select>
        <select name="status" aria-label="{{ __('Routing status') }}">
            <option value="">{{ __('All statuses') }}</option>
            @foreach (['enabled','disabled','unavailable'] as $value)
                <option value="{{ $value }}" @selected(($filters['status'] ?? '') === $value)>{{ __(ucfirst($value)) }}</option>
            @endforeach
        </select>
        @include('admin.inventory-size')
        <button type="submit" class="button button-secondary">{{ __('Filter') }}</button>
    </form>
    @if ($rows->isEmpty())
        <p class="empty-state">{{ $relays->isEmpty() ? __('No Relays yet. Paste a configuration or add an SSH server below.') : __('No matching Relays') }}
            <a href="{{ route('admin.connection-relays.index') }}">{{ __('Clear filters') }}</a>
        </p>
    @else
        <table class="route-grid relay-grid">
            <thead><tr>
                @foreach (['Relay','Protocol','Upstream','Status','Targets','Actions'] as $column)
                    <th scope="col">{{ __($column) }}</th>
                @endforeach
            </tr></thead>
            <tbody>
            @foreach ($rows as $relay)
                @php($manage = route('admin.connection-relays.index', ['manage' => $relay->id, ...$filters]))
                @php($status = $relay->routingStatus($unavailable))
                @php($count = (int) ($counts[$relay->id] ?? 0))
                <tr>
                    <td><div class="route-identity">
                        @include('admin.route-icon', ['icon' => $relay->protocolLabel()])
                        <strong>{{ $relay->display_name }}</strong>
                    </div></td>
                    <td>{{ $relay->protocolLabel() }}</td>
                    <td>
                        @if ($relay->via_relay_id === null)
                            <span class="muted">{{ __('Direct') }}</span>
                        @elseif ($parent = $byId->get($relay->via_relay_id))
                            <span class="mobile-via">{{ __('Via') }}</span>
                            <a class="route-link" href="{{ route('admin.connection-relays.index', ['manage'=>$parent->id,...$filters]) }}">{{ $parent->display_name }}</a>
                        @else
                            {{ __('Unavailable') }}
                        @endif
                    </td>
                    <td><span class="route-chip route-{{ $status }}">{{ __(ucfirst($status)) }}</span></td>
                    <td>
                        @if ($count)
                            <a class="route-link" href="{{ $manage }}#assigned-targets">{{ $count }} {{ $count === 1 ? __('Target') : __('Targets') }}</a>
                        @else
                            <span class="muted">0</span>
                        @endif
                    </td>
                    <td><div class="route-actions">
                        <form method="post" action="{{ route('admin.connection-relays.test', $relay) }}">
                            @csrf
                            <button class="button route-test" aria-label="{{ __('Test :name', ['name'=>$relay->display_name]) }}" type="submit">@include('admin.route-icon',['icon'=>'test']) {{ __('Test') }}</button>
                        </form>
                        <a class="button button-secondary" href="{{ $manage }}" aria-label="{{ __('Manage :name', ['name'=>$relay->display_name]) }}">{{ __('Manage') }}</a>
                    </div></td>
                </tr>
            @endforeach
            </tbody>
        </table>
        @include('admin.route-pages', ['destination'=>'admin.connection-relays.index','noun'=>__('Relays')])
    @endif
</section>
<p class="field-help">ⓘ {{ __('Enabled allows assignments. Test a Relay to check connectivity.') }}</p>

@if ($managed)
    <dialog open class="relay-drawer" data-relay-drawer aria-labelledby="manage-relay-title" data-admin-draft-scope>
        <header><h2 id="manage-relay-title">{{ __('Manage Relay') }}</h2>
            <a class="button button-secondary" href="{{ $index }}" data-close-drawer aria-label="{{ __('Close') }}">×</a>
        </header>
        @include('admin.partials.feedback')
        @include('admin.connection-relays.partials.manage', ['relay' => $managed])
    </dialog>
@endif


<section class="panel panel-wide relay-add" id="relay-add-heading" @if ($errors->any() && !$managed && ($addingSsh || $addingConfig || old('relay_action') === 'add')) data-add-error @endif aria-labelledby="relay-add-title" data-admin-draft-scope>
    <h2 id="relay-add-title">{{ __('Add Connection Relay') }}</h2>
    <p class="field-help">{{ __('Save to test the route and enable it on success. Configurations are encrypted and can be viewed by an Owner.') }}</p>
    <form class="form-stack form-stack-wide" method="post" action="{{ route('admin.connection-relays.import') }}" autocomplete="off" @if ($addingConfig) data-admin-restored-draft @endif>
        @csrf
        <input type="hidden" name="relay_action" value="add">
        @include('admin.connection-relays.partials.configuration', ['editing' => false, 'type' => $addingConfig ? old('relay_type') : 'auto', 'name' => $addingConfig ? old('display_name', '') : ''])
    </form>
    <details class="target-help-details" data-relay-ssh @if ($addingSsh) open @endif>
        <summary>{{ __('Add SSH Relay') }}</summary>
    <p class="field-help">{{ __('Before saving, obtain the PUBLIC SSH host key from the trusted console of the intermediary server and check its fingerprint. The form creates the Gateway client login identity separately. After saving, you will receive two complete host-specific setup commands; no private login key will be displayed.') }}</p>
    <form class="form-stack" method="post" action="{{ route('admin.connection-relays.store') }}" autocomplete="off" @if ($addingSsh) data-admin-restored-draft @endif>
        @csrf
        <input type="hidden" name="relay_action" value="add">
        @include('admin.connection-relays.partials.fields', ['prefix' => 'add', 'editing' => false, 'relay' => null])
        <div class="field">
            <label for="relay-add-password">{{ __('Current Owner password') }}</label>
            <input id="relay-add-password" type="password" name="current_password" data-admin-requires-intent autocomplete="current-password" maxlength="255" required>
        </div>
        <button class="button button-primary" type="submit">{{ __('Add Relay') }}</button>
    </form>
    </details>
</section>
@endsection
