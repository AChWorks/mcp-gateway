@php($lastPage = (int) ceil($total / $perPage))
<nav class="route-pages" aria-label="{{ $noun }}">
    <span>{{ ($page - 1) * $perPage + 1 }}–{{ min($page * $perPage, $total) }} {{ __('of') }} {{ $total }} {{ $noun }}</span>
    <div>
        @foreach ([$page - 1, ...range(max(1, $page - 2), min($lastPage, $page + 2)), $page + 1] as $number)
            @php($label = $loop->first ? __('Previous') : ($loop->last ? __('Next') : (string) $number))
            @php($text = $loop->first ? '‹' : ($loop->last ? '›' : (string) $number))
            @if ($number < 1 || $number > $lastPage)
                <span aria-disabled="true">{{ $text }}</span>
            @else
                <a href="{{ route($destination, ['page'=>$number,...array_diff_key($filters,['page'=>true])]) }}"
                   aria-label="{{ $label }}" @if ($number === $page) aria-current="page" @endif>{{ $text }}</a>
            @endif
        @endforeach
    </div>
</nav>
