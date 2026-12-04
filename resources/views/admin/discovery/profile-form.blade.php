@extends('admin.layout')
@section('title', $profile ? __('Edit discovery profile') : __('Add discovery profile'))
@section('form-page', '1')
@section('content')
@php
    $selection = $profile?->selection ?? [];
    $canReuseDraft = $profile === null || old('revision') === $profile->revision;
    $draft = fn ($key, $default) => $canReuseDraft ? old($key, $default) : $default;
    $selectedConnectors = $draft('connectors', $selection['connectors'] ?? (isset($seed['connector_type']) ? [$seed['connector_type']] : []));
@endphp
<div class="page-heading">
    <div><div class="eyebrow">{{ __('Discovery profiles') }}</div><h1>{{ $profile ? __('Edit discovery profile') : __('Add discovery profile') }}</h1>
        <p class="muted">{{ __('Filters discovery only; no changes to Target permissions, credentials or AI client authorizations.') }}</p></div>
    <a class="button button-secondary" href="{{ route('admin.discovery.profiles') }}">{{ __('Back to profiles') }}</a>
</div>
<section class="panel panel-wide">
    <h2>{{ __('Profile settings') }}</h2>
    @if($profile && old('revision') !== null && !$canReuseDraft)
        <p class="alert alert-error" role="alert">{{ __('The saved profile changed. Current settings are shown; review before saving.') }}</p>
    @endif
    <form method="post" class="form-stack" action="{{ $profile ? route('admin.discovery.profiles.update', $profile->id) : route('admin.discovery.profiles.store') }}">
        @csrf
        @if($profile) @method('PUT') <input type="hidden" name="revision" value="{{ $profile->revision }}"> @endif
        <div class="form-grid form-grid-conditional">
            <div class="field">
                <label for="name">{{ __('Profile name') }}</label>
                <input id="name" name="name" required maxlength="255" value="{{ $draft('name', $profile?->name) }}" @error('name') aria-invalid="true" aria-describedby="profile-name-error" @enderror>
                @error('name')<p class="field-error" id="profile-name-error">{{ $message }}</p>@enderror
            </div>
            @if(!$profile && $canManageWorkspace)
                <div class="field"><label for="kind">{{ __('Profile kind') }}</label>
                    <select id="kind" name="kind"><option value="personal" @selected(old('kind') === 'personal')>{{ __('Personal') }}</option><option value="workspace" @selected(old('kind') === 'workspace')>{{ __('Workspace') }}</option></select>
                </div>
            @elseif($profile)
                <p>{{ $profile->owner_user_id === null ? __('Workspace profile') : __('Personal profile') }}</p>
            @endif
            <div class="field target-span-all">
                <label for="scope_mode">{{ __('Target selection') }}</label>
                <select id="scope_mode" name="scope_mode">
                    <option value="all" @selected($draft('scope_mode', $selection['mode'] ?? ($seedTarget || $seedGroup ? 'selected' : 'all')) === 'all')>{{ __('All accessible Targets') }}</option>
                    <option value="selected" @selected($draft('scope_mode', $selection['mode'] ?? ($seedTarget || $seedGroup ? 'selected' : 'all')) === 'selected')>{{ __('Selected Targets and groups') }}</option>
                </select>
                <p class="field-help">{{ __('Selected Targets and group members are combined, then filtered by current access and connectors. An empty selection stays empty.') }}</p>
            </div>
        </div>
        @if(!$profile && $seedTarget)<input type="hidden" name="targets[]" value="{{ $seedTarget->getKey() }}"><p>{{ __('Initial Target') }}: {{ $seedTarget->display_name }}</p>@endif
        @if(!$profile && $seedGroup)<input type="hidden" name="groups[]" value="{{ $seedGroup->id }}"><p>{{ __('Initial group') }}: {{ $seedGroup->name }}</p>@endif
        <fieldset class="permission-fieldset">
            <legend>{{ __('Connector filters') }}</legend>
            <p class="field-help">{{ __('Leave all unchecked to include every supported connector.') }}</p>
            @foreach($connectors as $type)
                <label class="checkbox-option"><input type="checkbox" name="connectors[]" value="{{ $type }}" @checked(in_array($type, $selectedConnectors, true))><span>{{ $type }}</span></label>
            @endforeach
        </fieldset>
        <div class="form-grid">
            <div class="field"><label for="query">{{ __('Capability search preference') }}</label><input id="query" name="query" value="{{ $draft('query', $selection['query'] ?? (($seed['view'] ?? null) === 'operations' ? ($seed['query'] ?? '') : '')) }}"></div>
            <div class="field"><label for="category">{{ __('Provider category preference') }}</label><input id="category" name="category" value="{{ $draft('category', $selection['category'] ?? ($seed['category'] ?? '')) }}"></div>
        </div>
        @if($canManageWorkspace && (!$profile || $profile->owner_user_id === null))
            <div class="field"><label for="audience_mode">{{ __('Workspace audience') }}</label>
                <select id="audience_mode" name="audience_mode">
                    <option value="all" @selected($draft('audience_mode', $profile?->audience === null ? 'all' : 'selected') === 'all')>{{ __('All eligible users') }}</option>
                    <option value="selected" @selected($draft('audience_mode', $profile?->audience === null ? 'all' : 'selected') === 'selected')>{{ __('Selected users') }}</option>
                </select>
                <p class="field-help">{{ __('Applies to workspace profiles only. Each user still sees only their own accessible capabilities.') }}</p>
            </div>
        @endif
        <div class="action-row"><button class="button button-primary" type="submit">{{ $profile ? __('Save profile') : __('Create profile') }}</button></div>
    </form>
</section>
@if($profile)
    <section class="panel panel-wide" aria-labelledby="profile-members-title">
        <h2 id="profile-members-title">{{ __('Profile selection') }}</h2>
        <p class="muted">{{ __('Add or remove visible selections. Unavailable saved references are retained unless you explicitly clear that selection. This does not edit Target group membership.') }}</p>
        <div class="action-row">
            <a class="button {{ $memberType === 'targets' ? 'button-primary' : 'button-secondary' }}" href="{{ route('admin.discovery.profiles.edit', ['profile' => $profile->id, 'members' => 'targets']) }}">{{ __('Targets') }}</a>
            <a class="button {{ $memberType === 'groups' ? 'button-primary' : 'button-secondary' }}" href="{{ route('admin.discovery.profiles.edit', ['profile' => $profile->id, 'members' => 'groups']) }}">{{ __('Groups') }}</a>
            @if($profile->owner_user_id === null && $profile->audience !== null)
                <a class="button {{ $memberType === 'audience' ? 'button-primary' : 'button-secondary' }}" href="{{ route('admin.discovery.profiles.edit', ['profile' => $profile->id, 'members' => 'audience']) }}">{{ __('Audience') }}</a>
            @endif
        </div>
        <form class="filter-grid" method="get" action="{{ route('admin.discovery.profiles.edit', $profile->id) }}">
            <input type="hidden" name="members" value="{{ $memberType }}">
            <div class="field"><label for="member-search">{{ __('Search selection') }}</label><input id="member-search" name="search" type="search" value="{{ $memberSearch }}"></div>
            <div class="filter-actions"><button class="button button-secondary">{{ __('Search') }}</button></div>
        </form>
        <form class="form-stack" method="post" action="{{ route('admin.discovery.profiles.members', $profile->id) }}">
            @csrf
            <input type="hidden" name="revision" value="{{ $profile->revision }}"><input type="hidden" name="members" value="{{ $memberType }}">
            <input type="hidden" name="search" value="{{ $memberSearch }}"><input type="hidden" name="page" value="{{ $members->currentPage() }}">
            @if($members->isEmpty())<p class="empty-state">{{ __('No matching selections.') }}</p>@else
                <div class="table-wrap" tabindex="0" aria-label="{{ __('Profile selection') }}"><table>
                    <thead><tr><th scope="col">{{ __('Select') }}</th><th scope="col">{{ __('Name') }}</th><th scope="col">{{ __('Saved selection') }}</th></tr></thead>
                    <tbody>
                    @foreach($members as $member)
                        <tr><td><input type="checkbox" name="ids[]" value="{{ $member->getKey() }}" aria-label="{{ __('Select :name', ['name' => $member->display_name ?? $member->name]) }}"></td>
                            <td>{{ $member->display_name ?? $member->name }} @if($memberType === 'targets')<br><code>{{ $member->target_id }}</code>@endif</td>
                            <td>{{ in_array((string)$member->getKey(), $selectedMembers, true) ? __('Selected') : __('Not selected') }}</td>
                        </tr>
                    @endforeach
                    </tbody>
                </table></div>
                <div class="action-row">
                    <button class="button button-primary" name="action" value="add" type="submit">{{ __('Add selected') }}</button>
                    <button class="button button-secondary" name="action" value="remove" type="submit">{{ __('Remove selected') }}</button>
                </div>
            @endif
            <details class="target-help-details">
                <summary>{{ __('Clear this entire saved selection') }}</summary>
                <p>{{ __('This removes all saved references of this type, including unavailable ones. No access rules are changed.') }}</p>
                <button class="button button-secondary" name="action" value="clear" type="submit">{{ __('Clear selection') }}</button>
            </details>
        </form>
        @if($members->previousPageUrl() || $members->nextPageUrl())
            <nav class="pagination" aria-label="{{ __('Selection pages') }}">
                @if($members->previousPageUrl())<a rel="prev" href="{{ $members->previousPageUrl() }}">{{ __('Previous') }}</a>@endif
                <span>{{ __('Page :page', ['page' => $members->currentPage()]) }}</span>
                @if($members->nextPageUrl())<a rel="next" href="{{ $members->nextPageUrl() }}">{{ __('Next') }}</a>@endif
            </nav>
        @endif
    </section>
    <section class="panel panel-danger">
        <h2>{{ __('Remove profile') }}</h2>
        <details class="target-help-details">
            <summary>{{ __('Remove this saved view') }}</summary>
            <p>{{ __('Only the saved view is deleted. Targets, access and credentials are unchanged.') }}</p>
            <form method="post" action="{{ route('admin.discovery.profiles.destroy', $profile->id) }}">
                @csrf @method('DELETE') <input type="hidden" name="revision" value="{{ $profile->revision }}">
                <button class="button button-danger" type="submit">{{ __('Remove profile') }}</button>
            </form>
        </details>
    </section>
@endif
@endsection
