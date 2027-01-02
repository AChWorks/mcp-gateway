{{-- Form-owned failed drafts are summarized locally; every other error uses the shared shell. --}}
@php($inlineErrors = $__env->hasSection('admin-errors-inline'))
@php($globalErrors = ! $inlineErrors && ($errors->any() || session('target_connection_failed')))
@php($globalDiagnostics = session('diagnostic_code') && (! $inlineErrors || ! $errors->any()))
@php($showSuccess = session('status') && ! $errors->any() && ! session('target_connection_failed') && ! session('diagnostic_code'))
@if ($showSuccess || $globalErrors || $globalDiagnostics)
    <div id="admin-feedback" class="admin-feedback" data-admin-feedback tabindex="-1" autofocus
        role="group" aria-label="{{ __('Operation feedback') }}">
        @if ($showSuccess)
            <div class="alert alert-success" role="status">{{ session('status') }}</div>
        @endif
        @if ($globalErrors)
            <div class="alert alert-error" role="alert">
                <strong>{{ __('The action needs attention.') }}</strong>
                @if (session('target_connection_failed'))
                    <p>{{ __('Target authorization did not complete. Open your Target and try again.') }}</p>
                @endif
                @if ($errors->any())
                    <ul>
                        @foreach (array_unique($errors->all()) as $message)
                            <li>{{ $message }}</li>
                        @endforeach
                    </ul>
                @endif
            </div>
        @endif
        @if ($globalDiagnostics)
            @include('admin.partials.operation-diagnostic')
        @endif
    </div>
@endif
