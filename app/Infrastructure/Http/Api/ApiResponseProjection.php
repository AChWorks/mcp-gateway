<?php

namespace App\Infrastructure\Http\Api;

use App\Infrastructure\Http\SafeHttpResponse;
use stdClass;

/** Loss-aware application result. Exact wire bytes are preserved for binary data. */
final class ApiResponseProjection
{
    /**
     * @param  list<string>  $secrets
     * @return array<string,mixed>
     */
    public function project(SafeHttpResponse $response, array $secrets): array
    {
        $headers = [];
        $redactedHeaders = 0;
        foreach ($response->headers as $name => $values) {
            if (! ApiCredentialEcho::project($name, $secrets)['complete']) {
                $redactedHeaders++;

                continue;
            }
            $safe = [];
            foreach ($values as $value) {
                $projection = ApiCredentialEcho::project($value, $secrets);
                if (! $projection['complete'] || ! mb_check_encoding($projection['value'], 'UTF-8')) {
                    $redactedHeaders++;

                    continue;
                }
                $safe[] = $projection['value'];
            }
            if ($safe !== []) {
                $headers[$name] = $safe;
            }
        }
        $media = $response->header('Content-Type');
        if ($media !== null && ! ApiCredentialEcho::project($media, $secrets)['complete']) {
            $media = null;
        }
        $body = ApiCredentialEcho::project($response->body, $secrets);
        if ($response->body === '') {
            $data = null;
            $format = 'empty';
        } else {
            $type = strtolower(trim(explode(';', $media ?? '')[0]));
            if ($type === 'application/json' || str_ends_with($type, '+json') || $type === '') {
                $decoded = json_decode($response->body, false, 512, JSON_BIGINT_AS_STRING);
                $valid = json_last_error() === JSON_ERROR_NONE;
            } else {
                $valid = false;
                $decoded = null;
            }
            if ($valid) {
                $complete = true;
                $data = $this->jsonValue($decoded, $secrets, $complete);
                $body['complete'] = $body['complete'] && $complete;
                // Recheck the resulting representation when an echo was
                // observed: a credential may span serialized field boundaries.
                // If it cannot be localized safely, withhold the whole body.
                $serialized = json_encode($data);
                if ($serialized === false && $body['complete']) {
                    // A valid wire JSON number can exceed PHP's numeric
                    // representation. Preserve the safe original text.
                    $data = $response->body;
                    $format = 'text';
                } elseif ($serialized === false || ((! $body['complete'] || $serialized !== $response->body)
                    && ! ApiCredentialEcho::project($serialized, $secrets)['complete'])) {
                    $body['complete'] = false;
                    $data = null;
                    $format = 'redacted';
                } else {
                    $format = 'json';
                }
            } elseif (! $body['complete']) {
                $data = null;
                $format = 'redacted';
            } elseif (mb_check_encoding($response->body, 'UTF-8') && ($type === '' || str_starts_with($type, 'text/')
                || in_array($type, ['application/xml', 'application/yaml', 'application/javascript', 'application/json'], true)
                || str_ends_with($type, '+xml') || str_ends_with($type, '+json'))) {
                $data = $response->body;
                $format = 'text';
            } else {
                $data = base64_encode($response->body);
                $format = 'base64';
            }
        }

        return ['http_status' => $response->status, 'media_type' => $media, 'headers' => $headers,
            'data_format' => $format, 'data' => $data,
            'projection' => ['complete' => $body['complete'] && $redactedHeaders === 0,
                'body_redacted' => ! $body['complete'], 'omitted_header_values' => $redactedHeaders]];
    }

    /** @param list<string> $secrets */
    private function jsonValue(mixed $value, array $secrets, bool &$complete): mixed
    {
        if ($value instanceof stdClass) {
            $safe = new stdClass;
            foreach (get_object_vars($value) as $name => $child) {
                if (! ApiCredentialEcho::project((string) $name, $secrets)['complete']) {
                    $complete = false;

                    continue;
                }
                $safe->{$name} = $this->jsonValue($child, $secrets, $complete);
            }

            return $safe;
        }
        if (is_array($value)) {
            return array_map(function (mixed $child) use ($secrets, &$complete): mixed {
                return $this->jsonValue($child, $secrets, $complete);
            }, $value);
        }
        // JSON scalars can be numeric or boolean as well as strings. Preserve
        // their types except where their value itself echoes a credential.
        $encoded = is_string($value) ? $value : json_encode($value);
        if (is_string($encoded) && ! ApiCredentialEcho::project($encoded, $secrets)['complete']) {
            $complete = false;

            return null;
        }

        return $value;
    }
}
