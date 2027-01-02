<section class="panel panel-wide" aria-labelledby="route-title">
    <div class="section-heading">
        <h2 id="route-title">{{ __('Connection route') }}</h2>
        <div class="route-kind">
            <span class="route-chip">{{ $path['label'] }}@if (count($path['chain']) > 1) · {{ count($path['chain']) }} {{ __('hops') }}@endif</span>
            @include('admin.targets.route-check')
        </div>
    </div>
    <ol class="route-trail">
        <li>@include('admin.route-icon', ['icon'=>'target'])<strong>{{ __('Gateway') }}</strong><small>{{ __('Origin') }}</small></li>
        @if ($path['incomplete'])
            <li>{{ __('Incomplete Relay chain') }}</li>
        @elseif ($path['kind'] === 'relay' && !$path['via'])
            <li>{{ __('Relay') }}</li>
        @elseif ($path['kind'] === 'private')
            <li>{{ __('Private MCP via SSH') }}</li>
        @endif
        @foreach ($path['chain'] as $hop)
            <li>@include('admin.route-icon',['icon'=>$hop->protocolLabel()])<strong>{{ $hop->display_name }}</strong>
                <small>{{ $hop->protocolLabel() }} @if (!$hop->available()) · {{ __(ucfirst($hop->routingStatus())) }} @endif</small>
            </li>
        @endforeach
        @if ($path['mode'])
            <li>@include('admin.route-icon',['icon'=>'reverse'])<strong>{{ $path['mode'] }}</strong><small>127.0.0.1:{{ $target->reverse_listener_port }}</small></li>
        @endif
        <li>@include('admin.route-icon',['icon'=>'target'])<strong>{{ $target->display_name }}</strong><small>{{ $connectorUi?->label }} {{ __('Target') }}</small></li>
    </ol>
    <p class="field-help">
        @if ($health['route_unavailable'])
            {{ __('Route unavailable') }} ·
        @endif
        {{ match ($path['kind']) {
            'reverse' => __('The listener is local to the Gateway. It is not the remote server IP.'),
            'relay' => __('Traffic uses the selected Relay path. A failed hop will not switch the Target to Direct.'),
            'private' => __('The private service uses its configured SSH Target.'),
            default => __('The Gateway connects to the registered endpoint directly.'),
        } }}
    </p>
</section>
<div class="route-split">
    <section class="panel" aria-labelledby="route-target">
        <h2 id="route-target">{{ __('Target information') }}</h2>
        <dl class="route-info">
            <dt>{{ __('Target ID') }}</dt><dd><code>{{ $target->target_id }}</code></dd>
            <dt>{{ __('Connector') }}</dt><dd>{{ $connectorUi?->label ?? __('Unsupported connector') }}</dd>
            @if ($endpoint)
                <dt>{{ __('Registered endpoint') }}</dt><dd><code>{{ $endpoint }}</code></dd>
            @endif
            @if ($path['mode'])
                <dt>{{ __('Gateway listener') }}</dt><dd><code>127.0.0.1:{{ $target->reverse_listener_port }}</code></dd>
                <dt>{{ __('Setup') }}</dt><dd>{{ $path['mode'] }}</dd>
            @elseif ($path['via'])
                <dt>{{ __('Assigned Relay') }}</dt><dd>
                    @can('security.manage')
                        <a class="route-link" href="{{ route('admin.connection-relays.index', ['manage'=>$path['via']->id]) }}">{{ $path['via']->display_name }}</a>
                    @else
                        {{ $path['via']->display_name }}
                    @endcan
                </dd>
            @else
                <dt>{{ __('Network path') }}</dt><dd>{{ $path['label'] }}</dd>
            @endif
            <dt>{{ __('Gateway operations') }}</dt><dd>{{ $target->operations_paused ? __('Paused') : __('Enabled') }}</dd>
        </dl>
    </section>
    <section class="panel" aria-labelledby="route-health">
        <h2 id="route-health">{{ __('Connection and checks') }}</h2>
        <dl class="route-info">
            <dt>{{ __('Saved connection') }}</dt><dd>{{ str_replace('_', ' ', ucfirst($target->connection_state->value)) }}</dd>
            <dt>{{ __('Current route') }}</dt><dd>@include('admin.targets.route-check')</dd>
            <dt>{{ __('Last check') }}</dt><dd>{{ $health['observed'] ? substr($health['observed'],0,19).' UTC' : __('No current result') }}</dd>
            @if ($health['observed'] || count($health['checks']) === 1)
                <dt>{{ __('Check type') }}</dt>
                <dd>
                    @foreach ($health['checks'] as $check)
                        @if ($check['time'] === $health['observed'])
                            <div>{{ $check['kind'] }}@if (count($health['checks']) > 1) · {{ $check['error'] ? __('Failed') : __('Succeeded') }}@endif</div>
                        @endif
                    @endforeach
                </dd>
            @endif
        </dl>
        <p class="field-help">{{ __('Verification reflects recorded checks, not a live heartbeat.') }}</p>
    </section>
</div>
