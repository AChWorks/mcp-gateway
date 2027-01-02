<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\AdministratorPasswordConfirmation;
use App\Application\Access\OperationAdmission;
use App\Application\Admin\TargetConnectorAdmin;
use App\Application\Targets\TargetConnectorAdapter;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetConnectorRegistry;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Http\Controllers\Controller;
use App\Models\User;
use App\Support\OperationDiagnostics;
use App\Support\TargetFormInput;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Illuminate\Validation\ValidationException;

final class TargetConfigurationController extends Controller
{
    public function update(
        Request $request,
        Target $target,
        TargetConnectorRegistry $connectors,
        AdministratorPasswordConfirmation $confirmation,
        TargetConnectorAdmin $connectorAdmin,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::TargetsConfigure->value, $target);

        // Historical, Owner-paused connector types remain viewable but do
        // not acquire an executable configuration endpoint by accident.
        $adapter = $connectors->availableForTarget($target);
        abort_unless($adapter instanceof TargetConnectorAdapter, 404);

        $presenter = $connectorAdmin->forType($adapter->type());
        try {
            TargetFormInput::resetMovedPreferences($request);
            $definition = $presenter?->definition();
            $validated = $request->validate(
                $adapter->configurationRules($target),
                $definition->validationMessages ?? [],
                $definition->validationAttributes ?? [],
            );
            $confirmation->confirm($request);
            $actor = $request->user();
            abort_unless($actor instanceof User, 403);
            $result = $adapter->updateConfiguration($target, $validated, app(OperationAdmission::class)->targetGuard(
                $actor, $target, [GatewayPermission::TargetsConfigure],
            ), $actor);
        } catch (ValidationException $exception) {
            if ($request->expectsJson()) {
                throw $exception;
            }

            return back()->withErrors($exception->errors())
                ->withInput($this->safeInput($request, $presenter?->safeOldInputFields() ?? []))
                ->with('target_configuration_failed', true);
        } catch (TargetConnectorFailure $exception) {
            $code = $exception->reason ?? 'configuration_rejected';
            $reference = OperationDiagnostics::failure('target-configuration-update', $code, $target, $exception->diagnostics);

            return back()
                ->withErrors([$exception->field ?? 'configuration' => $exception->getMessage()])
                ->withInput($this->safeInput($request, $presenter?->safeOldInputFields() ?? []))
                ->with('diagnostic_code', $code)
                ->with('diagnostic_context', OperationDiagnostics::safeContext($exception->diagnostics))
                ->with('diagnostic_reference', $reference)
                ->with('target_configuration_failed', true);
        }

        return redirect()->route('admin.targets.show', ['target' => $target->target_id])
            ->with('status', $result->statusMessage);
    }

    /**
     * Never flash login passwords, private keys, key passphrases, Owner
     * passwords or other arbitrary POST fields to the session.
     *
     * @param  list<string>  $fields
     * @return array<string,mixed>
     */
    private function safeInput(Request $request, array $fields): array
    {
        $revision = $request->input('configuration_revision');

        // A safe draft is meaningful only with the revision it was submitted
        // against. Never flash arbitrary input as a revision identifier.
        return [
            ...TargetFormInput::replayable($request, $fields),
            'configuration_revision' => is_string($revision) && preg_match('/\A[a-f0-9]{64}\z/D', $revision) === 1
                ? $revision : '',
        ];
    }
}
