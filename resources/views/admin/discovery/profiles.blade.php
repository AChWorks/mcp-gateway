@extends('admin.layout')
@section('title', __('Discovery profiles'))
@section('content')
<div class="page-heading">
    <div><div class="eyebrow">{{ __('Discovery') }}</div><h1>{{ __('Discovery profiles') }}</h1>
        <p class="muted">{{ __('Optional saved filters. A profile does not grant, deny or revoke access.') }}</p></div>
    <div class="action-row">
        <a class="button button-secondary" href="{{ route('admin.discovery.index') }}">{{ __('Back to Discovery') }}</a>
        <a class="button button-primary" href="{{ route('admin.discovery.profiles.create') }}">{{ __('Add profile') }}</a>
    </div>
</div>
<section class="panel panel-wide">
    <form class="filter-grid" method="get" action="{{ route('admin.discovery.profiles') }}">
        <div class="field"><label for="search">{{ __('Search profiles') }}</label><input id="search" name="search" type="search" value="{{ $search }}"></div>
        <div class="filter-actions"><button class="button button-secondary">{{ __('Search') }}</button><a href="{{ route('admin.discovery.profiles') }}">{{ __('Clear') }}</a></div>
    </form>
    @if($profiles->isEmpty())<p class="empty-state">{{ __('No matching profiles. All accessible is always available.') }}</p>
    @else
        <div class="table-wrap"><table>
            <thead><tr><th scope="col">{{ __('Profile') }}</th><th scope="col">{{ __('Kind') }}</th><th scope="col">{{ __('Actions') }}</th></tr></thead>
            <tbody>
            @foreach($profiles as $profile)
                <tr><td><strong>{{ $profile->name }}</strong></td>
                    <td>{{ $profile->owner_user_id === null ? __('Workspace') : __('Personal') }}</td>
                    <td>
                        @if(in_array($profile->id, $visibleIds, true))<a href="{{ route('admin.discovery.index', ['profile_id' => $profile->id]) }}">{{ __('Browse') }}</a>@endif
                        @if($profile->owner_user_id === $actorId || ($profile->owner_user_id === null && $canManageWorkspace))
                            <a href="{{ route('admin.discovery.profiles.edit', $profile->id) }}">{{ __('Edit') }}</a>
                        @endif
                    </td>
                </tr>
            @endforeach
            </tbody>
        </table></div>
        @if($profiles->previousPageUrl() || $profiles->nextPageUrl())
            <nav class="pagination" aria-label="{{ __('Profile pages') }}">
                @if($profiles->previousPageUrl())<a rel="prev" href="{{ $profiles->previousPageUrl() }}">{{ __('Previous') }}</a>@endif
                <span>{{ __('Page :page', ['page' => $profiles->currentPage()]) }}</span>
                @if($profiles->nextPageUrl())<a rel="next" href="{{ $profiles->nextPageUrl() }}">{{ __('Next') }}</a>@endif
            </nav>
        @endif
    @endif
</section>
@endsection
