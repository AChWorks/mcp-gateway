<?php

namespace App\Http\Controllers\Admin;

use App\Domain\Targets\Target;
use App\Support\OperationDiagnostics;
use Illuminate\Http\RedirectResponse;
use Throwable;

final class TargetConnectionFeedback
{
    public function unexpected(Target $target, string $operation, Throwable $exception): RedirectResponse
    {
        // A test only authenticates the endpoint and writes local verification
        // evidence; no SSH command or remote credential revocation takes place.
        // Other connector operations can have uncertain side effects.
        $message = match ($operation) {
            'target-endpoint-reachability' => __('The unauthenticated HTTPS endpoint check could not be confirmed. No API key or mutating request was sent and authentication status was not updated. Review the diagnostic reference and configured API root before retrying.'),
            'target-metadata-test' => $target->connector_type === 'ssh_direct'
                ? __('SSH verification did not complete reliably. No remote command or credential revocation was requested. The saved verification state may be incomplete; reload Target details and review the diagnostic reference before deciding to verify again.')
                : __('The remote connection check did not complete reliably. Its saved verification result may be incomplete; reload Target details and inspect diagnostics before deciding whether a fresh check is safe.'),
            'target-connect', 'target-reconnect' => __('Gateway could not confirm the connection or reconnection result. Inspect current Target authorization and connection status before attempting it again.'),
            default => __('Gateway could not durably confirm this operation. Reload the Target recovery status. Do not repeat an uncertain remote revoke or restore the old credential.'),
        };

        return $this->failed(
            $target,
            $message,
            $operation,
            'operation_unconfirmed',
            [
                'retry_safe' => false,
                'failure_origin' => 'unknown',
                'failure_stage' => 'operation',
                // Distinguish read-only SSH authentication verification from
                // side-effecting remote operations in ALL rendered guidance.
                'operation_kind' => $operation === 'target-metadata-test'
                    && $target->connector_type === 'ssh_direct' ? 'ssh_verify' : null,
                // Only safe type: raw internal errors may contain SQL parameters.
                'exception_class' => $exception::class,
            ],
        );
    }

    /** @param array<string,mixed> $diagnostics */
    public function failed(Target $target, string $message, string $operation, string $code, array $diagnostics): RedirectResponse
    {
        $reference = OperationDiagnostics::failure($operation, $code, $target, $diagnostics);
        $stage = $diagnostics['failure_stage'] ?? null;
        $safeStage = is_string($stage) && preg_match('/^[a-z_]{2,32}$/D', $stage) === 1
            ? $stage : null;

        return redirect()->route('admin.targets.show', ['target' => $target->target_id])
            ->withErrors(['target' => $message])
            ->with('diagnostic_code', $code)
            ->with('diagnostic_stage', $safeStage)
            ->with('diagnostic_context', OperationDiagnostics::safeContext($diagnostics))
            ->with('diagnostic_reference', $reference);
    }
}
