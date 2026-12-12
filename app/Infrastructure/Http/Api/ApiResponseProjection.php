<?php

namespace App\Infrastructure\Http\Api;

use App\Infrastructure\Http\SafeHttpResponse;
use App\Support\JsonFidelity;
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
        $secrets = ApiCredentialEcho::matchKeys($secrets);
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
        $body = $this->projectBody($response, $secrets);

        return ['http_status' => $response->status, 'media_type' => $body['media_type'], 'headers' => $headers,
            'data_format' => $body['data_format'], 'data' => $body['data'],
            'projection' => ['complete' => $body['projection']['complete'] && $redactedHeaders === 0,
                'body_redacted' => $body['projection']['body_redacted'], 'omitted_header_values' => $redactedHeaders,
                ...($body['projection']['numeric_values_as_strings'] ?? false ? ['numeric_values_as_strings' => true] : []),
                ...($body['projection']['duplicate_members_omitted'] ?? false ? ['duplicate_members_omitted' => true] : [])]];
    }

    /**
     * Project only the response body for connectors that do not expose arbitrary
     * response headers. Retain the caller's established whole-body redaction
     * contract where required; the shared loss-aware numeric/format path is
     * identical for all connectors.
     *
     * @param  list<string>  $secrets
     * @return array{media_type:?string,data_format:string,data:mixed,projection:array{complete:bool,body_redacted:bool,numeric_values_as_strings?:bool,duplicate_members_omitted?:bool}}
     */
    public function projectBody(SafeHttpResponse $response, array $secrets, bool $retainPartialBody = true): array
    {
        $secrets = ApiCredentialEcho::matchKeys($secrets);
        $media = $response->header('Content-Type');
        if ($media !== null && (! mb_check_encoding($media, 'UTF-8')
            || ! ApiCredentialEcho::project($media, $secrets)['complete'])) {
            $media = null;
        }
        $body = ApiCredentialEcho::project($response->body, $secrets);
        if (! $retainPartialBody && ! $body['complete']) {
            // No need to decode or traverse a body that this connector
            // already withholds in full. Never relax the original echo check.
            return ['media_type' => $media, 'data_format' => 'redacted', 'data' => '[REDACTED]',
                'projection' => ['complete' => false, 'body_redacted' => true]];
        }
        $numberStrings = false;
        $duplicateMembers = false;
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
                $fidelity = JsonFidelity::inspect($response->body, $decoded);
                $numberStrings = $fidelity['numeric_values_as_strings'];
                $duplicateMembers = $fidelity['duplicate_members_omitted'];
                $roundTrips = $fidelity['round_trips'];
                if (! $fidelity['inspection_complete']) {
                    // Inspection itself could not complete. Retain exact safe
                    // wire text, never an unchecked redacted representation.
                    $data = $body['complete'] ? $response->body : null;
                    $format = $body['complete'] ? 'text' : 'redacted';
                } else {
                    $decoded = $fidelity['value'];
                    $complete = true;
                    // Whole-body consumers have already inspected the full
                    // source. They need only verify the final representation,
                    // not build a second tree for selective redaction. Partial
                    // consumers retain the established field-by-field policy.
                    $data = $secrets === [] || ! $retainPartialBody
                        ? $decoded : $this->jsonValue($decoded, $secrets, $complete);
                    $body['complete'] = $body['complete'] && $complete;
                    // Recheck changed representations: a credential may
                    // span serialized boundaries. A previously inspected
                    // whole body that round-trips needs no second encoding.
                    $serialized = $roundTrips && ($secrets === [] || ! $retainPartialBody)
                        ? $response->body : json_encode($data);
                    if ($serialized === false && $body['complete']) {
                        $data = $response->body;
                        $format = 'text';
                    } elseif ($serialized === false || ((! $body['complete'] || $serialized !== $response->body)
                        && ! ApiCredentialEcho::project($serialized, $secrets)['complete'])) {
                        $body['complete'] = false;
                        $data = null;
                        $format = 'redacted';
                    } elseif (($numberStrings || $duplicateMembers) && $body['complete']) {
                        // The original JSON text is lossless and safe. Do not
                        // present rounded numbers or collapsed members as exact.
                        $data = $response->body;
                        $format = 'text';
                    } else {
                        $format = 'json';
                    }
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

        if (! $retainPartialBody && (! $body['complete']
            || ($format === 'base64' && ! ApiCredentialEcho::project($data, $secrets)['complete']))) {
            $body['complete'] = false;
            $data = '[REDACTED]';
            $format = 'redacted';
        }
        $numericTypeChanged = $format === 'json' && $numberStrings;
        $membersOmitted = $format === 'json' && $duplicateMembers;

        return ['media_type' => $media, 'data_format' => $format, 'data' => $data,
            'projection' => ['complete' => $body['complete'] && ! $numericTypeChanged && ! $membersOmitted,
                'body_redacted' => ! $body['complete'],
                ...($numericTypeChanged ? ['numeric_values_as_strings' => true] : []),
                ...($membersOmitted ? ['duplicate_members_omitted' => true] : [])]];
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
