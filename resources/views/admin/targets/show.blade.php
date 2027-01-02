@extends('admin.layout')

@section('title', __('Target details'))

@section('content')
@php($endpoint = isset($sshConfig) ? $sshConfig->endpoint()->destinationLabel() : $path['endpoint'])
<div class="page-heading">
    <div>
        <a class="route-link" href="{{ route('admin.targets.index') }}">‹ {{ __('Back to Targets') }}</a>
        <div class="route-kind"><h1>{{ $target->display_name }}</h1> <span class="route-chip">{{ $connectorUi?->label ?? __('Unsupported connector') }}</span></div>
        @if ($endpoint)
            <code class="small-code">{{ $endpoint }}</code>
        @endif
    </div>
    <div class="filter-actions">
        @canany(['targets.update', 'targets.configure'], $target)
            <a class="button button-secondary" href="{{ route('admin.targets.edit', ['target' => $target->target_id]) }}">{{ __('Edit Target') }}</a>
        @endcanany
        @if (isset($sshConfig) && $sshHasCredential)
                @if (! $target->operations_paused)
                @can('targets.test', $target)
                    <form method="post" action="{{ route('admin.targets.test', ['target' => $target->target_id]) }}">
                        @csrf
                        <button class="button button-primary" type="submit">{{ __('Verify SSH host and login') }}</button>
                    </form>
                @endcan
                @endif
        @endif
    </div>
</div>

@include('admin.targets.connection-route')

<section class="panel panel-wide target-recovery-panel" aria-labelledby="target-recovery-title">
    <div class="section-heading">
        <div>
            <div class="eyebrow">{{ __('Connection and recovery') }}</div>
            <h2 id="target-recovery-title">{{ $recovery['title'] }}</h2>
        </div>
        <span class="badge badge-{{ ($recovery['tone'] === 'caution' || ($health['attention'] ?? false)) ? 'warning' : 'neutral' }}">{{ ($recovery['tone'] === 'caution' || ($health['attention'] ?? false)) ? __('Action required') : __('Status') }}</span>
    </div>
    <p class="target-recovery-intro" role="status">{{ $recovery['description'] }}</p>
    <dl class="target-recovery-grid">
        <div>
            <dt>{{ __('Reachability evidence') }}</dt>
            <dd>
                @if (isset($health) && ($health['route_unavailable'] || $health['checks'] !== []))
                    @include('admin.targets.health-status', ['health' => $health])
                @endif
                @if (! isset($health) || $health['checks'] === [])
                    {{ $recovery['reachability'] }}
                @endif
            </dd>
        </div>
        <div><dt>{{ __('Authorization') }}</dt><dd>{{ $recovery['authorization'] }}</dd></div>
        <div><dt>{{ __('Ongoing operation') }}</dt><dd>{{ $recovery['operation'] }}</dd></div>
    </dl>
    @if ($recovery['history'] !== null)
        <p class="target-recovery-history"><strong>{{ __('Diagnostic history') }}:</strong> {{ $recovery['history'] }}</p>
    @endif

    @if ($connectorUi?->recoveryActionsView !== null)
        @include($connectorUi->recoveryActionsView)
    @endif
</section>

<section class="panel panel-wide" aria-labelledby="target-operations-title">
    <h2 id="target-operations-title">{{ __('Gateway operations') }}</h2>
    <p role="status"><strong>{{ $target->operations_paused ? __('Paused') : __('Enabled') }}</strong>
        — {{ $target->operations_paused
            ? __('New Gateway operations against this Target are blocked. Stored connection, credentials, grants and existing remote Jobs are preserved; running Jobs are not stopped.')
            : __('This Target can accept new authorized Gateway operations. Connection status is shown separately above.') }}
    </p>
    @can('targets.operations.manage', $target)
        <form method="post" action="{{ route('admin.targets.operations.update', ['target' => $target->target_id]) }}">
            @csrf
            <input type="hidden" name="state" value="{{ $target->operations_paused ? 'enabled' : 'paused' }}">
            <button class="button {{ $target->operations_paused ? 'button-primary' : 'button-secondary' }}" type="submit">
                {{ $target->operations_paused ? __('Resume Target operations') : __('Pause Target operations') }}
            </button>
        </form>
    @endcan
    <p class="field-help">{{ __('Pausing does not revoke connector authorization or delete stored credentials. Explicit administrative credential recovery and local inventory remain available.') }}</p>
    @if ($target->ai_guidance !== null && $target->ai_guidance !== '')
        <div class="target-subsection" aria-label="{{ __('AI guidance') }}">
            <h3>{{ __('AI guidance') }}</h3>
            <p class="target-ai-guidance-text">{{ $target->ai_guidance }}</p>
            <p class="field-help">{{ __('A contextual note for AI clients. It does not grant access or require confirmation.') }}</p>
        </div>
    @endif
</section>

@if ($connectorUi?->operationsView !== null && ! $target->operations_paused)
    @include($connectorUi->operationsView)
@endif

<section class="panel panel-wide" aria-labelledby="target-info-title">
    <h2 id="target-info-title">{{ __('Target connection and identity') }}</h2>
    <details class="target-help-details">
        <summary>{{ __('Target details and diagnostic history') }}</summary>
        <dl class="detail-list">
        <dt>{{ __('Target ID') }}</dt><dd><code>{{ $target->target_id }}</code></dd>
        <dt>{{ __('Connector') }}</dt><dd>{{ $connectorUi?->label ?? __('Unsupported connector') }} <code class="small-code">{{ $target->connector_type }}</code></dd>
        <dt>{{ __('Connection state') }}</dt><dd>{{ str_replace('_', ' ', ucfirst($target->connection_state->value)) }}</dd>
        <dt>{{ __('Last tested') }}</dt><dd>{{ $target->last_tested_at?->toIso8601String() ?? __('Not yet tested') }}</dd>
        <dt>{{ __('Recorded diagnostic (may be historical)') }}</dt><dd><code>{{ $target->last_error_code ?? __('No recorded error') }}</code></dd>
        @if ($target->last_error_code !== null)
            <dt>{{ __('What happened') }}</dt>
            <dd>{{ \App\Support\OperationDiagnostics::summary($target->last_error_code) }}</dd>
            <dt>{{ __('Suggested checks') }}</dt>
            <dd>{{ \App\Support\OperationDiagnostics::nextStep($target->last_error_code) }}</dd>
        @endif
        <dt>{{ __('Last failure') }}</dt><dd>{{ $target->last_failure_at?->toIso8601String() ?? __('No recorded failure') }}</dd>
        @if ($connectorUi?->detailRowsView !== null)
            @include($connectorUi->detailRowsView)
        @endif
        </dl>
    </details>
    @if ($connectorUi?->detailActionsView !== null)
        @include($connectorUi->detailActionsView)
    @else
        <p class="muted">{{ __('This connector is not yet available for enrollment. Its stored record does not establish supported authentication or operation semantics.') }}</p>
    @endif
</section>
@if ($connectorUi?->extraView !== null)
    @include($connectorUi->extraView)
@endif

@can('targets.remove', $target)
<details class="panel panel-danger admin-collapsible-panel" @if ($errors->any() && in_array(old('target_remove_action'), ['remove', 'forget'], true)) open @endif >
    <summary><h2 id="target-remove-title" class="admin-disclosure-heading">{{ __('Remove Target — advanced / destructive') }}</h2></summary>
    @if ($canRemoveSafely)
        <p class="muted" id="remove-target-help">{{ __('Removing a Target permanently removes its scoped assignments and local connector metadata. Disconnect its connector first. A later Target with the same ID cannot inherit prior permissions.') }}</p>
        <form method="post" action="{{ route('admin.targets.destroy', ['target' => $target->target_id]) }}" class="form-stack" aria-describedby="remove-target-help">
            @csrf
            <input type="hidden" name="target_remove_action" value="remove">
            @method('DELETE')
            <label>
                <input type="checkbox" name="confirm_remove" value="yes" required id="remove_target_confirmation" @error('confirm_remove') aria-invalid="true" @enderror aria-describedby="remove-target-help{{ $errors->has('confirm_remove') ? ' remove_target_confirmation-error' : '' }}">
                {{ __('I understand this permanently removes the registered Target and its assignments.') }}
            </label>
            @error('confirm_remove')<p class="field-error" id="remove_target_confirmation-error" role="alert">{{ $message }}</p>@enderror
            <div class="filter-actions">
                <button class="button button-danger" type="submit">{{ __('Remove Target') }}</button>
            </div>
        </form>
    @else
        <p class="muted">{{ __('Normal removal requires a completed connector disconnect and resolved credentials. If the remote service is permanently unavailable, you may explicitly forget the Target locally instead.') }}</p>
                <div class="target-subsection" aria-labelledby="forget-target-title">
                    <h3 id="forget-target-title">{{ __('Remove locally without remote revocation') }}</h3>
                    <p class="field-help" id="forget-target-help">{{ __('This permanently deletes the Target, encrypted credentials, pending OAuth/refresh/revocation state and Target-specific access assignments from this Gateway. No remote connection or revocation is attempted. Existing remote OAuth authorization or Unix-account access may remain valid, and remote in-flight operations cannot be undone. Revoke access separately at the remote service when possible.') }}</p>
                    <form method="post" action="{{ route('admin.targets.forget', ['target' => $target->target_id]) }}" class="form-stack" aria-describedby="forget-target-help">
                        @csrf
                        <input type="hidden" name="target_remove_action" value="forget">
                        @method('DELETE')
                        <div class="field">
                            <label for="forget_target_id">{{ __('Type the exact Target ID to permanently remove locally:') }} <code>{{ $target->target_id }}</code></label>
                            <input id="forget_target_id" name="confirm_target_id" type="text" maxlength="64" required autocomplete="off" data-admin-manual-entry data-admin-server-value="" spellcheck="false" @error('confirm_target_id') aria-invalid="true" aria-describedby="forget_target_id-error" @enderror>
                            @error('confirm_target_id')<p class="form-error" role="alert" id="forget_target_id-error">{{ $message }}</p>@enderror
                        </div>
                        <label class="target-trust-confirmation">
                            <input type="checkbox" name="confirm_local_only" value="yes" required id="forget_local_only" @error('confirm_local_only') aria-invalid="true" aria-describedby="forget_local_only-error" @enderror>
                            <span>{{ __('I understand this permanently erases the local Target and its credentials and assignments.') }}</span>
                        </label>
                        @error('confirm_local_only')<p class="form-error" role="alert" id="forget_local_only-error">{{ $message }}</p>@enderror
                        <label class="target-trust-confirmation">
                            <input type="checkbox" name="confirm_remote_revocation_unknown" value="yes" required id="forget_remote_revocation_unknown" @error('confirm_remote_revocation_unknown') aria-invalid="true" @enderror aria-describedby="forget-target-help{{ $errors->has('confirm_remote_revocation_unknown') ? ' forget_remote_revocation_unknown-error' : '' }}">
                            <span>{{ __('I understand remote authorization or access is NOT revoked or verified by this action.') }}</span>
                        </label>
                        @error('confirm_remote_revocation_unknown')<p class="form-error" role="alert" id="forget_remote_revocation_unknown-error">{{ $message }}</p>@enderror
                        <div class="field">
                            <label for="forget_owner_password">{{ __('Your current Gateway password') }}</label>
                            <input id="forget_owner_password" name="current_password" data-admin-requires-intent type="password" required maxlength="255" autocomplete="current-password" @error('current_password') aria-invalid="true" aria-describedby="forget_owner_password-error" @enderror>
                            @error('current_password')<p class="form-error" role="alert" id="forget_owner_password-error">{{ $message }}</p>@enderror
                        </div>
                        <div class="filter-actions">
                            <button class="button button-danger" type="submit">{{ __('Permanently remove Target locally') }}</button>
                        </div>
                    </form>
                </div>
    @endif
    @error('target')
        <p class="form-error" role="alert">{{ $message }}</p>
    @enderror
</details>
@endcan

@endsection
