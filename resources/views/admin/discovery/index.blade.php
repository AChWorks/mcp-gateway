@extends('admin.layout')
@section('title', __('Discovery'))
@section('content')
<div class="page-heading">
    <div>
        <div class="eyebrow">{{ __('Workspace') }}</div>
        <h1>{{ __('Discovery') }}</h1>
        <p class="muted">{{ __('Find capabilities across your accessible Targets. Discovery filters presentation only; they never change permissions.') }}</p>
    </div>
    <a class="button button-secondary" href="{{ route('admin.discovery.profiles') }}">{{ __('Manage profiles') }}</a>
</div>
<section class="panel panel-wide" aria-labelledby="discovery-filters-title">
    <h2 id="discovery-filters-title">{{ __('Find capabilities') }}</h2>
    <form class="form-stack" data-discovery-filters method="get" action="{{ route('admin.discovery.index') }}">
        <div class="target-field-grid">
            <div class="field target-span-all">
                <label for="query">{{ __('Search') }}</label>
                <input id="query" name="query" type="search" value="{{ $filters['query'] }}">
            </div>
            <div class="field">
                <label for="profile_id">{{ __('Discovery profile') }}</label>
                <select id="profile_id" name="profile_id">
                    <option value="">{{ __('All accessible') }}</option>
                    @foreach($profiles as $profile)
                        <option value="{{ $profile->id }}" @selected($filters['profile_id'] === $profile->id)>{{ $profile->name }} · {{ $profile->owner_user_id === null ? __('Workspace') : __('Personal') }}</option>
                    @endforeach
                </select>
            </div>
            <div class="field">
                <label for="view">{{ __('Search scope') }}</label>
                <select id="view" name="view">
                    <option value="targets" @selected($filters['view'] === 'targets')>{{ __('Targets (local inventory)') }}</option>
                    <option value="operations" @selected($filters['view'] === 'operations')>{{ __('Capabilities (live provider catalogs)') }}</option>
                </select>
            </div>
            <div class="field">
                <label for="connector_type">{{ __('Connector') }}</label>
                <select id="connector_type" name="connector_type">
                    <option value="">{{ __('Any connector') }}</option>
                    @foreach($connectors as $type)
                        <option value="{{ $type }}" @selected($filters['connector_type'] === $type)>{{ $type }}</option>
                    @endforeach
                </select>
            </div>
            <div class="field">
                <label for="group_id">{{ __('Target group') }}</label>
                <select id="group_id" name="group_id">
                    <option value="">{{ __('Any group') }}</option>
                    @foreach($groups as $group)
                        <option value="{{ $group->id }}" @selected($filters['group_id'] === $group->id)>{{ $group->name }}</option>
                    @endforeach
                </select>
            </div>
            <div class="target-field-grid form-grid-conditional target-span-all">
                <div class="field">
                    <label for="target_id">{{ __('Target ID') }}</label>
                    <input id="target_id" name="target_id" value="{{ $filters['target_id'] }}" maxlength="64">
                </div>
                <div class="field" data-discovery-category>
                    <label for="category">{{ __('Provider category (capabilities only)') }}</label>
                    <input id="category" name="category" value="{{ $filters['category'] }}">
                </div>
            </div>
            <p class="field-help target-span-all" data-discovery-retained-category hidden data-label="{{ __('Provider category retained for capability searches: :category') }}"></p>
        </div>
        <div class="action-row">
            <button class="button button-primary" type="submit">{{ __('Search') }}</button>
            <a class="button button-secondary" href="{{ route('admin.discovery.index') }}">{{ __('Clear') }}</a>
            <a class="button button-secondary" href="{{ route('admin.discovery.profiles.create', array_filter(\Illuminate\Support\Arr::except($filters, ['cursor', 'profile_id']))) }}">{{ __('Create profile from explicit filters') }}</a>
        </div>
    </form>
</section>
<section class="panel panel-wide" aria-labelledby="discovery-results-title">
    <h2 id="discovery-results-title">{{ __('Results') }}</h2>
    @if(!($result['ok'] ?? false))
        <p class="alert alert-error" role="alert">{{ __('Discovery could not complete.') }} <code>{{ $result['error'] }}</code></p>
        <a href="{{ route('admin.discovery.index', \Illuminate\Support\Arr::except($filters, ['cursor'])) }}">{{ __('Restart search') }}</a>
    @elseif($filters['view'] === 'targets')
        <p class="muted">{{ __('Local inventory only. Remote catalogs have not been scanned.') }}</p>
        @if($result['targets'] === [])
            <p class="empty-state">{{ __('No accessible Targets match these filters.') }}</p>
        @else
            <div class="table-wrap" tabindex="0" aria-label="{{ __('Discovery results') }}"><table>
                <thead><tr><th scope="col">{{ __('Target') }}</th><th scope="col">{{ __('Connector') }}</th><th scope="col">{{ __('State') }}</th><th scope="col">{{ __('Actions') }}</th></tr></thead>
                <tbody>
                @foreach($result['targets'] as $target)
                    <tr>
                        <td><strong>{{ $target['display_name'] }}</strong><br><code>{{ $target['target_id'] }}</code></td>
                        <td>{{ $target['connector_type'] }}</td>
                        <td>{{ $target['connection_state'] }} @if($target['operations_paused']) · {{ __('Paused') }} @endif</td>
                        <td><a href="{{ route('admin.discovery.index', [...\Illuminate\Support\Arr::except($filters, ['cursor', 'query']), 'view' => 'operations', 'target_id' => $target['target_id']]) }}">{{ __('Browse capabilities') }}</a></td>
                    </tr>
                @endforeach
                </tbody>
            </table></div>
        @endif
    @else
        <p class="muted">{{ __('Live results, not a snapshot. Provider metadata is descriptive; execution permissions are evaluated separately.') }}</p>
        @foreach($result['coverage'] as $coverage)
            <p><code>{{ $coverage['target_id'] }}</code> · {{ __($coverage['status']) }} · {{ $coverage['connection_state'] }} @if($coverage['operations_paused']) · {{ __('Paused') }} @endif
                @if(!$coverage['page_complete']) — {{ __('Incomplete or unavailable catalog') }} @endif
                @if(isset($coverage['evidence']['account_connection_url']))
                    <a href="{{ $coverage['evidence']['account_connection_url'] }}">{{ __('Manage account connection') }}</a>
                @endif
                @if(isset($coverage['evidence']['diagnostic_reference']))
                    <span class="muted">{{ __('Reference') }}: <code>{{ $coverage['evidence']['diagnostic_reference'] }}</code></span>
                @endif
            </p>
            @if(isset($coverage['evidence']['next_step']))
                <p class="muted">{{ __($coverage['evidence']['next_step']) }}</p>
            @endif
        @endforeach
        @if($result['items'] === [])
            <p class="empty-state">{{ $result['next_cursor'] !== null ? __('No matching capabilities in this page. Continue to examine more.') : ($result['coverage_complete'] ? __('No matching capabilities in the examined live range.') : __('Results are incomplete. Unavailable catalogs may contain additional capabilities.')) }}</p>
        @else
            <div class="table-wrap" tabindex="0" aria-label="{{ __('Discovery results') }}"><table>
                <thead><tr><th scope="col">{{ __('Capability') }}</th><th scope="col">{{ __('Target') }}</th><th scope="col">{{ __('Categories') }}</th><th scope="col">{{ __('Actions') }}</th></tr></thead>
                <tbody>
                @foreach($result['items'] as $item)
                    <tr>
                        <td><strong>{{ $item['title'] ?? $item['name'] }}</strong><br><code>{{ $item['name'] }}</code>
                            @if($item['description'] !== null)<p class="muted">{{ $item['description'] }}</p>@endif
                        </td>
                        <td><code>{{ $item['target_id'] }}</code><br>{{ $item['connector_type'] }}</td>
                        <td>{{ $item['groups'] === [] ? __('Ungrouped') : implode(', ', $item['groups']) }}</td>
                        <td>@if(!$item['detail_available'])<p class="muted">{{ __('Incomplete definition') }}</p>@endif<a href="{{ route('admin.discovery.detail', ['target_id' => $item['target_id'], 'identity' => $item['identity'], 'back' => array_filter($filters, fn ($value) => $value !== null)]) }}">{{ __('Details') }}</a></td>
                    </tr>
                @endforeach
                </tbody>
            </table></div>
        @endif
        @if($result['traversal_complete'])
            <p class="muted">{{ $result['coverage_complete'] ? __('Examined live traversal complete.') : __('Traversal ended with incomplete coverage.') }}</p>
        @else
            <p class="muted">{{ __('More provider pages or Targets remain unexamined.') }}</p>
        @endif
    @endif
    @if(($result['next_cursor'] ?? null) !== null)
        <nav class="pagination" aria-label="{{ __('Discovery pages') }}">
            <a class="button button-secondary" rel="next" href="{{ route('admin.discovery.index', [...$filters, 'cursor' => $result['next_cursor']]) }}">{{ __('Continue search') }}</a>
        </nav>
    @endif
</section>
@endsection
