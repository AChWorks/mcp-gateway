<?php

namespace App\Infrastructure\Http\Api;

use App\Support\OperationDiagnostics;
use InvalidArgumentException;
use JsonException;

/** Native JSON parser evidence; neither a schema nor a transport authority. */
final class OpenApiJsonParseFailure extends InvalidArgumentException
{
    public function __construct(private readonly JsonException $cause, private readonly int $depth)
    {
        parent::__construct('API description cannot be parsed.', previous: $cause);
    }

    /** @return array<string,mixed> */
    public function evidence(bool $remote): array
    {
        return [
            'reason' => 'invalid_document_json',
            'failure_origin' => $remote
                ? ($this->cause->getCode() === JSON_ERROR_DEPTH ? 'gateway_response' : 'downstream_http')
                : 'gateway_admission',
            'failure_stage' => $remote ? 'response_body' : 'admission',
            'request_not_sent' => ! $remote,
            ...OperationDiagnostics::jsonDecodeContext($this->cause, $this->depth),
        ];
    }
}
