<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\AdministratorPasswordConfirmation;
use App\Application\Access\OperationAdmission;
use App\Application\Targets\WpAiBridgeTargetConnectionException;
use App\Application\Targets\WpAiBridgeTargetConnectionService;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Http\Controllers\Controller;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeMcpClient;
use App\Infrastructure\Connectors\WpAiBridge\WpAiBridgeTargetAdapter;
use App\Models\User;
use App\Support\CorrelationId;
use Closure;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Gate;
use Throwable;

/** Explicit WordPress recovery workflows, not a generic Target OAuth engine. */
final class WordpressTargetRecoveryController extends Controller
{
    public function __construct(
        private readonly OperationAdmission $admission,
        private readonly TargetConnectionFeedback $feedback,
    ) {}

    public function finishDisconnect(
        Request $request,
        Target $target,
        WpAiBridgeTargetConnectionService $connections,
        WpAiBridgeTargetAdapter $adapter,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::TargetsDisconnect->value, $target);
        $validated = $request->validate(['intent_id' => ['required', 'ulid']]);

        try {
            $connections->disconnect($target, (string) $validated['intent_id'], $this->disconnectGuard($target));

            return redirect()->route('admin.targets.show', ['target' => $target->target_id])
                ->with('status', __('Disconnect confirmed. The old authorization is removed locally; you can now authorize WordPress again.'));
        } catch (WpAiBridgeTargetConnectionException $exception) {
            return $this->feedback->failed($target, $adapter->connectionFailureMessage($exception), 'wordpress-disconnect-finish', $exception->reason, $exception->diagnostics);
        } catch (Throwable $exception) {
            return $this->feedback->unexpected($target, 'wordpress-disconnect-finish', $exception);
        }
    }

    public function cancelDisconnect(
        Request $request,
        Target $target,
        WpAiBridgeTargetConnectionService $connections,
        WpAiBridgeMcpClient $bridge,
        WpAiBridgeTargetAdapter $adapter,
        AdministratorPasswordConfirmation $confirmation,
        ActivityRecorder $activity,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::TargetsDisconnect->value, $target);
        Gate::authorize(GatewayPermission::TargetsConnect->value, $target);

        $validated = $request->validate([
            'intent_id' => ['required', 'ulid'],
            'confirm_target_id' => ['required', 'string', 'max:64'],
        ]);
        if (! hash_equals($target->target_id, (string) $validated['confirm_target_id'])) {
            return back()->withErrors(['confirm_target_id' => __('Target ID confirmation does not match.')]);
        }
        $confirmation->confirm($request);

        $actor = $request->user();
        abort_unless($actor instanceof User, 403);
        $authorize = $this->admission->targetGuard($actor, $target,
            [GatewayPermission::TargetsDisconnect, GatewayPermission::TargetsConnect]);
        try {
            $connections->cancelNeverSentDisconnect(
                $target,
                (string) $validated['intent_id'],
                static fn (array $routing) => $bridge->verifyExistingAuthorization($routing, CorrelationId::current(), $authorize),
                static fn (Target $locked) => $activity->recordRequired(
                    CorrelationId::current(), 'wordpress-disconnect-cancel-verified', 'success', $locked,
                ),
                $authorize,
            );

            return redirect()->route('admin.targets.show', ['target' => $target->target_id])
                ->with('status', __('Disconnect cancellation confirmed: no revoke was sent and the existing WordPress authorization passed a fresh authenticated catalog check.'));
        } catch (WpAiBridgeTargetConnectionException $exception) {
            return $this->feedback->failed($target, $adapter->connectionFailureMessage($exception), 'wordpress-disconnect-cancel', $exception->reason, $exception->diagnostics);
        } catch (Throwable $exception) {
            return $this->feedback->unexpected($target, 'wordpress-disconnect-cancel', $exception);
        }
    }

    public function reconcileDisconnect(
        Request $request,
        Target $target,
        WpAiBridgeTargetConnectionService $connections,
        WpAiBridgeTargetAdapter $adapter,
        AdministratorPasswordConfirmation $confirmation,
        ActivityRecorder $activity,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::TargetsDisconnect->value, $target);

        $validated = $request->validate([
            'intent_id' => ['required', 'ulid'],
            'confirm_target_id' => ['required', 'string', 'max:64'],
            'wordpress_client_revoked' => ['required', 'in:yes'],
            'other_clients_affected' => ['required', 'in:yes'],
        ]);
        if (! hash_equals($target->target_id, (string) $validated['confirm_target_id'])) {
            return back()->withErrors(['confirm_target_id' => __('Target ID confirmation does not match.')]);
        }
        $confirmation->confirm($request);

        try {
            $connections->reconcileRevokedDisconnect(
                $target, (string) $validated['intent_id'],
                static fn (Target $locked) => $activity->recordRequired(
                    CorrelationId::current(), 'wordpress-disconnect-remote-revocation-attested',
                    'operator-attested', $locked,
                ),
                $this->disconnectGuard($target),
            );

            return redirect()->route('admin.targets.show', ['target' => $target->target_id])
                ->with('status', __('Local authorization was cleared based on your WordPress-side revocation attestation, not independent Gateway proof. Authorize a new WordPress session when ready.'));
        } catch (WpAiBridgeTargetConnectionException $exception) {
            return $this->feedback->failed($target, $adapter->connectionFailureMessage($exception), 'wordpress-disconnect-reconcile', $exception->reason, $exception->diagnostics);
        } catch (Throwable $exception) {
            return $this->feedback->unexpected($target, 'wordpress-disconnect-reconcile', $exception);
        }
    }

    public function reconcileRefresh(
        Request $request,
        Target $target,
        WpAiBridgeTargetConnectionService $connections,
        WpAiBridgeTargetAdapter $adapter,
        AdministratorPasswordConfirmation $confirmation,
        ActivityRecorder $activity,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::TargetsDisconnect->value, $target);

        $validated = $request->validate([
            'intent_id' => ['required', 'ulid'],
            'confirm_target_id' => ['required', 'string', 'max:64'],
            'wordpress_client_revoked' => ['required', 'in:yes'],
            'other_clients_affected' => ['required', 'in:yes'],
        ]);
        if (! hash_equals($target->target_id, (string) $validated['confirm_target_id'])) {
            return back()->withErrors(['confirm_target_id' => __('Target ID confirmation does not match.')]);
        }
        $confirmation->confirm($request);

        try {
            $connections->reconcileRevokedRefresh(
                $target,
                (string) $validated['intent_id'],
                static function (Target $locked) use ($activity): void {
                    $activity->recordRequired(
                        CorrelationId::current(),
                        'wordpress-refresh-remote-revocation-attested',
                        'operator-attested',
                        $locked,
                    );
                },
                $this->disconnectGuard($target),
            );

            return redirect()->route('admin.targets.show', ['target' => $target->target_id])
                ->with('status', __('Local WordPress credential cleared on your remote-revocation attestation. This Gateway did not verify remote revocation. Reapprove the Gateway client in WordPress, then authorize this Target again.'));
        } catch (WpAiBridgeTargetConnectionException $exception) {
            return $this->feedback->failed($target, $adapter->connectionFailureMessage($exception), 'wordpress-refresh-reconcile', $exception->reason, $exception->diagnostics);
        }
    }

    /** @return Closure():bool */
    private function disconnectGuard(Target $target): Closure
    {
        $actor = request()->user();
        abort_unless($actor instanceof User, 403);

        return $this->admission->targetGuard($actor, $target, [GatewayPermission::TargetsDisconnect]);
    }
}
