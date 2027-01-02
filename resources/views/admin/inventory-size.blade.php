<select name="per_page" aria-label="{{ __('Rows per page') }}">
    @foreach (\App\Http\Controllers\Admin\InventoryPageSize::OPTIONS as $size)
        <option value="{{ $size }}" @selected($size === $perPage)>{{ __(':count per page', ['count' => $size]) }}</option>
    @endforeach
</select>
