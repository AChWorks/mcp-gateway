<?php

namespace App\Infrastructure\Http\Api;

use App\Infrastructure\Http\SafeHttpResponse;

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
        if (! $body['complete']) {
            $data = null;
            $format = 'redacted';
        } elseif ($response->body === '') {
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
                $data = $decoded;
                $format = 'json';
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
}
