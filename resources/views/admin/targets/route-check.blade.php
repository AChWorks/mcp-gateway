<span class="route-chip route-{{ $health['status'] }}">{{ match ($health['status']) {
    'verified' => __('Verified'),
    'failed' => __('Check failed'),
    'unavailable' => __('Unavailable'),
    default => __('Not verified'),
} }}</span>
