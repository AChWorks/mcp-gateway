@extends('admin.layout')

@section('title', __('Targets'))

@section('content')
<div class="page-heading route-heading">
    <div>
        <h1>{{ __('Targets') }} <span class="route-count" aria-hidden="true">{{ $inventory['total'] }}</span></h1>
        <p class="muted">{{ __('See how each Target connects and when its route was last checked.') }}</p>
    </div>
    @can('targets.create')
        <a class="button button-primary" href="{{ route('admin.targets.create') }}">＋ {{ __('Add Target') }}</a>
    @endcan
</div>

<section class="panel panel-wide route-panel" aria-labelledby="targets-list-title">
    <h2 id="targets-list-title" class="sr-only">{{ __('Registered Targets') }}</h2>
    <form method="get" action="{{ route('admin.targets.index') }}" class="route-filters" data-route-filters>
        <div class="route-search">
            @include('admin.route-icon', ['icon' => 'search'])
            <input id="search" name="search" type="search" maxlength="160" aria-label="{{ __('Search Target name, ID, SSH host or IP') }}" placeholder="{{ __('Search by Target, endpoint or Relay') }}" value="{{ $filters['search'] ?? '' }}">
        </div>
        <select name="route" aria-label="{{ __('Route') }}">
            <option value="">{{ __('All routes') }}</option>
            @foreach (['direct'=>'Direct','relay'=>'Relay','reverse'=>'Reverse SSH','private'=>'Private MCP via SSH'] as $value=>$label)
                <option value="{{ $value }}" @selected($filters['route'] === $value)>{{ __($label) }}</option>
            @endforeach
        </select>
        <select name="check" aria-label="{{ __('Last check') }}">
            <option value="">{{ __('All checks') }}</option>
            @foreach (['verified'=>'Verified','unverified'=>'Not verified','failed'=>'Check failed','unavailable'=>'Unavailable'] as $value=>$label)
                <option value="{{ $value }}" @selected($filters['check'] === $value)>{{ __($label) }}</option>
            @endforeach
        </select>
        @include('admin.inventory-size', ['perPage' => $inventory['per_page']])
        <button type="submit" class="button button-secondary">{{ __('Filter') }}</button>
        <details class="route-extra" @if ($filters['connection_state'] || $filters['connector_type'] || $filters['needs_review']) open @endif>
            <summary>{{ __('More filters') }}</summary>
            <div class="filter-grid">
                <div class="field">
                    <label for="connection_state">{{ __('Connection state') }}</label>
                    <select id="connection_state" name="connection_state">
                        <option value="">{{ __('Any state') }}</option>
                        @foreach ($connectionStates as $state)
                            <option value="{{ $state->value }}" @selected($filters['connection_state'] === $state->value)>{{ str_replace('_', ' ', ucfirst($state->value)) }}</option>
                        @endforeach
                    </select>
                </div>
                <div class="field">
                    <label for="connector_type">{{ __('Connector') }}</label>
                    <select id="connector_type" name="connector_type">
                        <option value="">{{ __('Any connector') }}</option>
                        @foreach ($connectorOptions as $type => $label)
                            <option value="{{ $type }}" @selected(($filters['connector_type'] ?? null) === $type)>{{ $label }}</option>
                        @endforeach
                    </select>
                </div>
                <div class="field">
                    <label class="checkbox-option" for="needs_review">
                        <input id="needs_review" name="needs_review" type="checkbox" value="1" @checked($filters['needs_review'] ?? false)>
                        <span>{{ __('Needs review') }}</span>
                    </label>
                </div>
                <div class="filter-actions">
                    <button class="button button-primary" type="submit">{{ __('Filter') }}</button>
                    <a class="button button-secondary" href="{{ route('admin.targets.index') }}">{{ __('Clear') }}</a>
                </div>
            </div>
        </details>
    </form>

    @if ($inventory['items'] === [])
        <p class="empty-state">{{ __('No permitted Targets match the selected filters.') }}</p>
    @else
        <div class="table-wrap targets-table-wrap">
            <table class="targets-table route-grid">
                <colgroup>
                    <col class="targets-col-identity">
                    <col class="targets-col-connector">
                    <col class="targets-col-route">
                    <col class="targets-col-connection">
                    <col class="targets-col-operations">
                    <col class="targets-col-actions">
                </colgroup>
                <thead>
                    <tr>
                        <th scope="col">{{ __('Target') }}</th>
                        <th scope="col">{{ __('Connector') }}</th>
                        <th scope="col">{{ __('Route') }}</th>
                        <th scope="col">{{ __('Last check') }}</th>
                        <th scope="col">{{ __('Operations') }}</th>
                        <th scope="col">{{ __('Actions') }}</th>
                    </tr>
                </thead>
                <tbody>
                    @foreach ($inventory['items'] as $target)
                        @php($presentation = $presentations[$target->target_id])
                        @php($connectorUi = $presentation['definition'])
                        @php($recovery = $presentation['recovery'])
                        @php($identity = $presentation['identity'] ?? null)
                        @php($path = $routes[$target->target_id])
                        @php($health = $presentation['health'])
                        <tr>
                            <td>
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Target') }}</span>
                                <div class="route-identity">
                                    @include('admin.route-icon', ['icon'=>'target'])
                                    <div class="target-cell target-cell-identity">
                                        <strong class="target-display-name">{{ $target->display_name }}</strong>
                                        <code class="small-code {{ $identity || $path['endpoint'] ? 'sr-only' : '' }}">{{ $target->target_id }}</code>
                                        @if ($connectorUi?->inventoryIdentityView !== null)
                                            @include($connectorUi->inventoryIdentityView)
                                        @elseif ($path['endpoint'])
                                            <code dir="ltr" class="small-code target-meta">{{ $path['endpoint'] }}</code>
                                        @endif
                                    </div>
                                </div>
                            </td>
                            <td>
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Connector') }}</span>
                                <div class="target-cell">
                                    <strong>{{ $presentation['label'] }}</strong>
                                    <code class="small-code sr-only">{{ $target->connector_type }}</code>
                                </div>
                            </td>
                            <td>
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Route') }}</span>
                                <div class="target-cell">
                                    <strong class="route-kind">@include('admin.route-icon',['icon'=>$path['kind']]) {{ $path['label'] }}</strong>
                                    @if ($path['via'])
                                        <span class="target-meta">{{ $path['via']->display_name }} · {{ $path['via']->protocolLabel() }}@if (count($path['chain']) > 1) · {{ count($path['chain']) }} {{ __('hops') }}@endif</span>
                                    @elseif ($path['mode'])
                                        <span class="target-meta">{{ $path['mode'] }} · {{ __('Gateway listener') }} {{ $target->reverse_listener_port }}</span>
                                    @endif
                                </div>
                            </td>
                            <td>
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Last check') }}</span>
                                <details class="route-evidence">
                                    <summary>
                                        @include('admin.targets.route-check')
                                        @if ($health['observed'])
                                            <span class="target-meta">{{ substr($health['observed'],0,16) }} UTC</span>
                                        @endif
                                    </summary>
                                    <span class="target-meta">{{ __('Connection') }} · {{ str_replace('_', ' ', ucfirst($target->connection_state->value)) }}</span>
                                    @if ($identity)
                                        <span class="target-meta">{{ __('SSH IP status') }} · {{ str_replace('_', ' ', $identity['ip_status']) }}</span>
                                    @endif
                                    @include('admin.targets.health-status')
                                    @if ($connectorUi?->inventoryStatusView !== null)
                                        @include($connectorUi->inventoryStatusView)
                                    @elseif ($health['checks'] === [])
                                        <span class="target-meta">{{ $recovery['title'] }}</span>
                                    @endif
                                </details>
                            </td>
                            <td>
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Gateway operations') }}</span>
                                <span class="route-chip {{ $target->operations_paused ? 'route-failed' : '' }}" title="{{ $target->operations_paused ? __('New Target operations are blocked') : __('Subject to access permissions') }}">{{ $target->operations_paused ? __('Paused') : __('Enabled') }}</span>
                            </td>
                            <td class="table-action targets-actions-cell">
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Actions') }}</span>
                                <div class="target-actions">
                                    <a class="button button-secondary target-action-button" href="{{ route('admin.targets.show', ['target' => $target->target_id]) }}">{{ __('Inspect') }}</a>
                                    @if (isset($manageableTargets[$target->getKey()]))
                                        <details class="target-action-confirm">
                                            <summary class="button button-secondary target-action-button" title="{{ $target->operations_paused ? __('Resume') : __('Pause') }}">
                                                <span class="sr-only">{{ $target->operations_paused ? __('Resume') : __('Pause') }}</span>
                                                @include('admin.route-icon', ['icon' => $target->operations_paused ? 'resume' : 'pause'])
                                            </summary>
                                            <div class="target-action-confirm-body">
                                                <p>{{ $target->operations_paused
                                                    ? __('Resume new Gateway operations for this Target?')
                                                    : __('Block new Gateway operations for this Target?') }}
                                                    <strong>{{ $target->display_name }}</strong>
                                                </p>
                                                <form method="post" action="{{ route('admin.targets.operations.update', ['target' => $target->target_id]) }}">
                                                    @csrf
                                                    <input type="hidden" name="state" value="{{ $target->operations_paused ? 'enabled' : 'paused' }}">
                                                    <button class="button {{ $target->operations_paused ? 'button-primary' : 'button-secondary' }} target-action-button" type="submit">{{ $target->operations_paused ? __('Confirm Resume') : __('Confirm Pause') }}</button>
                                                </form>
                                            </div>
                                        </details>
                                    @endif
                                </div>
                            </td>
                        </tr>
                    @endforeach
                </tbody>
            </table>
        </div>
    @endif

    @if (count($inventory['items']))
        @include('admin.route-pages', ['destination'=>'admin.targets.index', 'noun'=>__('Targets'), 'page'=>$inventory['page'],
            'total'=>$inventory['total'], 'perPage'=>$inventory['per_page'], 'filters'=>array_filter($filters, fn ($v) => $v !== null && $v !== false)])
    @else
        <a class="route-link" href="{{ route('admin.targets.index') }}">{{ __('Clear filters') }}</a>
    @endif
</section>
<p class="field-help">ⓘ {{ __('Checks are recorded observations. Operations depend on your permissions.') }}</p>
@endsection
