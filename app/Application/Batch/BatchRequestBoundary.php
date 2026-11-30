<?php

namespace App\Application\Batch;

use App\Infrastructure\Activity\ActivityRecorder;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use Throwable;

/** Shared Web/MCP request evidence; the durable worker journal owns effects. */
final readonly class BatchRequestBoundary
{
    public function __construct(private ActivityRecorder $activity) {}

    /** @return array<string,mixed> */
    public function run(string $operation, callable $execute): array
    {
        try {
            return $execute();
        } catch (BatchRequestRejection $exception) {
            $code = 'batch_not_admitted';
            $message = $exception->getMessage();
            $details = [
                'failure_origin' => 'gateway_admission',
                'failure_stage' => 'admission',
                'request_not_sent' => true,
                'source_error_code' => $exception->reason,
                'source_error_message' => $message,
            ];
        } catch (Throwable $exception) {
            // A submit/cancel may have committed before the response failed.
            // Never classify a generic database/runtime failure as a denial.
            $mutation = in_array($operation, ['target-batch-create', 'target-batch-cancel'], true);
            $code = $mutation ? 'batch_request_unconfirmed' : 'batch_request_failed';
            $message = match ($operation) {
                'target-batch-create' => 'Batch creation could not be confirmed. Recover using the same request_id; do not submit a new request_id.',
                'target-batch-cancel' => 'Batch cancellation could not be confirmed. Inspect the original Batch before retrying.',
                default => 'Batch request could not be completed. Inspect the diagnostic reference.',
            };
            $details = [
                'failure_origin' => 'gateway_runtime',
                'failure_stage' => 'operation',
                'retry_safe' => false,
                ...OperationDiagnostics::unexpectedExceptionContext($exception),
            ];
        }

        $reference = CorrelationId::current();
        $this->activity->record($reference, $operation, 'failure', null, $code, $details);

        return ['ok' => false, 'error' => [
            'code' => $code, 'message' => $message, 'diagnostic_reference' => $reference,
        ]];
    }
}
