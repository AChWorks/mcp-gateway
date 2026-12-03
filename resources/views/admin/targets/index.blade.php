@extends('admin.layout')

@section('title', __('Targets'))

@section('content')
<div class="page-heading">
    <div>
        <div class="eyebrow">{{ __('Connectors') }}</div>
        <h1>{{ __('Gateway Targets') }}</h1>
        <p class="muted">{{ __('One stable Target ID per connector endpoint. Results are limited to your permitted Targets.') }}</p>
    </div>
    @can('targets.create')
        <a class="button button-primary" href="{{ route('admin.targets.create') }}">{{ __('Add Target') }}</a>
    @endcan
</div>

<section class="panel panel-wide" aria-labelledby="targets-list-title">
    <h2 id="targets-list-title" class="sr-only">{{ __('Registered Targets') }}</h2>
    <form method="get" action="{{ route('admin.targets.index') }}" class="filter-grid">
        <div class="field">
            <label for="search">{{ __('Search Target name, ID, SSH host or IP') }}</label>
            <input id="search" name="search" type="search" maxlength="160" value="{{ $filters['search'] ?? '' }}">
        </div>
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
    </form>

    @if ($inventory['items'] === [])
        <p class="empty-state">{{ __('No permitted Targets match the selected filters.') }}</p>
    @else
        <div class="table-wrap targets-table-wrap">
            <table class="targets-table">
                <colgroup>
                    <col class="targets-col-identity">
                    <col class="targets-col-connector">
                    <col class="targets-col-connection">
                    <col class="targets-col-operations">
                    <col class="targets-col-actions">
                </colgroup>
                <thead>
                    <tr>
                        <th scope="col">{{ __('Target') }}</th>
                        <th scope="col">{{ __('Connector') }}</th>
                        <th scope="col">{{ __('Connection') }}</th>
                        <th scope="col">{{ __('Gateway operations') }}</th>
                        <th scope="col">{{ __('Actions') }}</th>
                    </tr>
                </thead>
                <tbody>
                    @foreach ($inventory['items'] as $target)
                        @php($presentation = $presentations[$target->target_id])
                        @php($connectorUi = $presentation['definition'])
                        @php($recovery = $presentation['recovery'])
                        @php($identity = $presentation['identity'] ?? null)
                        @php($connectionTone = match ($target->connection_state->value) {
                            'connected' => 'neutral',
                            'error' => 'danger',
                            'pending', 'reassigning', 'reconnect_required' => 'warning',
                            default => 'neutral',
                        })
                        <tr>
                            <td>
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Target') }}</span>
                                <div class="target-cell target-cell-identity">
                                    <strong class="target-display-name">{{ $target->display_name }}</strong>
                                    <code class="small-code">{{ $target->target_id }}</code>
                                    @if ($connectorUi?->inventoryIdentityView !== null)
                                        @include($connectorUi->inventoryIdentityView)
                                    @endif
                                </div>
                            </td>
                            <td>
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Connector') }}</span>
                                <div class="target-cell">
                                    <strong>{{ $presentation['label'] }}</strong>
                                    <code class="small-code">{{ $target->connector_type }}</code>
                                </div>
                            </td>
                            <td>
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Connection') }}</span>
                                <div class="target-cell target-cell-status">
                                    <span><span class="badge badge-{{ $connectionTone }}">{{ str_replace('_', ' ', ucfirst($target->connection_state->value)) }}</span></span>
                                    @include('admin.targets.health-status', ['health' => $presentation['health']])
                                    @if ($connectorUi?->inventoryStatusView !== null)
                                        @include($connectorUi->inventoryStatusView)
                                    @elseif ($presentation['health']['checks'] === [])
                                        <span class="target-meta">{{ $recovery['title'] }}</span>
                                    @endif
                                </div>
                            </td>
                            <td>
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Gateway operations') }}</span>
                                <div class="target-cell target-cell-status">
                                    <span><span class="badge badge-{{ $target->operations_paused ? 'warning' : 'neutral' }}">{{ $target->operations_paused ? __('Paused') : __('Enabled') }}</span></span>
                                    <span class="target-meta">{{ $target->operations_paused ? __('New Target operations are blocked') : __('Subject to access permissions') }}</span>
                                </div>
                            </td>
                            <td class="table-action targets-actions-cell">
                                <span class="targets-mobile-label" aria-hidden="true">{{ __('Actions') }}</span>
                                <div class="target-actions">
                                    <a class="button button-secondary target-action-button" href="{{ route('admin.targets.show', ['target' => $target->target_id]) }}">{{ __('Inspect') }}</a>
                                    @if (isset($manageableTargets[$target->getKey()]))
                                        <details class="target-action-confirm">
                                            <summary class="button button-secondary target-action-button">{{ $target->operations_paused ? __('Resume') : __('Pause') }}</summary>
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

    <nav class="pagination" aria-label="{{ __('Target pages') }}">
        @if ($inventory['page'] > 1)
            <a class="button button-secondary" rel="prev" href="{{ route('admin.targets.index', [...$baseQuery, 'page' => $inventory['page'] - 1]) }}">{{ __('Previous') }}</a>
        @else
            <span></span>
        @endif
        <span>{{ __('Page :page', ['page' => $inventory['page']]) }}</span>
        @if ($inventory['has_more'])
            <a class="button button-secondary" rel="next" href="{{ route('admin.targets.index', [...$baseQuery, 'page' => $inventory['page'] + 1]) }}">{{ __('Next') }}</a>
        @endif
    </nav>
</section>
@endsection
