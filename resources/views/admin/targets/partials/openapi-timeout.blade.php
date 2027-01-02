<div class="field">
    <label for="{{ $id }}">{{ __('OpenAPI timeout (seconds)') }}</label>
    <input id="{{ $id }}" type="number" min="1" step="1" name="{{ $name }}" inputmode="numeric"
           value="{{ old($name, $seconds) }}" placeholder="{{ \App\Infrastructure\Http\Api\ApiHttpBudgets::OPENAPI_DEFAULT_SECONDS }}"
           @error($name) aria-invalid="true" @enderror aria-describedby="{{ $id }}-help{{ $errors->has($name) ? ' '.$id.'-error' : '' }}">
    <p class="field-help" id="{{ $id }}-help">{{ __('Leave blank to use :seconds seconds per OpenAPI download. API requests keep their own timeout.', ['seconds' => \App\Infrastructure\Http\Api\ApiHttpBudgets::OPENAPI_DEFAULT_SECONDS]) }}</p>
    @error($name)<p class="field-error" id="{{ $id }}-error" role="alert">{{ $message }}</p>@enderror
</div>
