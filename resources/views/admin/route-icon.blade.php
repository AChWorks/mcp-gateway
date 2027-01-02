<svg class="route-icon" data-icon="{{ $icon }}" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    @switch($icon)
        @case('pause') <path fill="currentColor" stroke="none" d="M5 4h5v16H5zm9 0h5v16h-5z"/> @break
        @case('resume') <path fill="currentColor" d="M6 4v16l13-8z"/> @break
        @case('search') <circle cx="10" cy="10" r="7"/><path d="m15 15 6 6"/> @break
        @case('SSH') <path d="m4 6 6 6-6 6m8 0h8"/> @break
        @case('test') <path d="M2 12h5l3-9 4 18 3-9h5"/> @break
        @case('WireGuard') <path d="M12 2 3 6q0 12 9 16 9-4 9-16zm-4 10 3 3 5-6"/> @break
        @case('HTTP') @case('SOCKS5') <path d="M3 8h17l-4-4M21 16H4l4 4"/> @break
        @case('target') <rect x="3" y="3" width="18" height="8" rx="2"/><rect x="3" y="13" width="18" height="8" rx="2"/><path d="M7 7h1m-1 10h1"/> @break
        @case('relay') <path d="M10 13a5 5 0 0 0 7 0l4-4a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-4 4a5 5 0 0 0 7 7l2-2"/> @break
        @case('reverse') <path d="M4 8h10a6 6 0 0 1 0 12h-2M9 3 4 8l5 5"/> @break
        @case('direct') <path d="M3 12h18m-6-6 6 6-6 6"/> @break
        @default <circle cx="12" cy="12" r="10"/><ellipse cx="12" cy="12" rx="4" ry="10"/><path d="M2 12h20"/>
    @endswitch
</svg>
