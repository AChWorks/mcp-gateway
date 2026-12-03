@extends('admin.layout')
@section('title', __('Your connection'))
@section('content')
<div class="page-heading">
    <div><div class="eyebrow">{{ __('Personal authorization') }}</div><h1>{{ $target->display_name }}</h1></div>
    @can('targets.view', $target)
        <a href="{{ route('admin.targets.show', ['target' => $target->target_id]) }}">{{ __('Back to Target') }}</a>
    @endcan
</div>
<section class="panel panel-wide">
    @if($target->operations_paused)<p role="status">{{ __('Target operations are paused.') }}</p>@endif
    @include('admin.targets.connectors.generic-mcp.personal-connection')
</section>
@endsection
