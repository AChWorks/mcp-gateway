<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\AdministratorPasswordConfirmation;
use App\Application\Targets\ImportedRelayService;
use App\Domain\Access\GatewayPermission;
use App\Http\Controllers\Controller;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\Relay\RelayEngine;
use App\Support\CorrelationId;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\MessageBag;
use Illuminate\Support\ViewErrorBag;
use Illuminate\Validation\ValidationException;
use Illuminate\View\View;
use RuntimeException;

final class ImportedRelayController extends Controller
{
    public function __construct(
        private readonly AdministratorPasswordConfirmation $password,
        private readonly ImportedRelayService $imports,
    ) {}

    /** Only the deliberate, password-confirmed POST reads the saved plaintext. */
    public function reveal(Request $request, ConnectionRelay $relay, ActivityRecorder $activity): View
    {
        Gate::authorize(GatewayPermission::SecurityManage->value);
        abort_unless($relay->imported(), 404);
        $this->password->confirm($request);
        try {
            $configuration = RelayEngine::open($relay);
        } catch (RuntimeException $e) {
            throw ValidationException::withMessages(['relay' => $e->getMessage()]);
        }
        $activity->recordRequired(CorrelationId::current(), 'connection-relay-view-configuration', 'success');

        return view('admin.connection-relays.edit', compact('relay', 'configuration'));
    }

    public function save(Request $request, ?ConnectionRelay $relay = null): RedirectResponse|Response
    {
        Gate::authorize(GatewayPermission::SecurityManage->value);
        abort_if($relay && ! $relay->imported(), 404);
        try {
            $fields = $request->validate([
                'relay_configuration' => ['required', 'string'],
                'relay_type' => ['required', 'in:auto,xray,wireguard,socks,http'],
                'display_name' => ['nullable', 'string', 'max:160'],
                'relay_revision' => [$relay ? 'required' : 'nullable', 'integer', 'min:1'],
            ]);
            $this->password->confirm($request);
        } catch (ValidationException $exception) {
            throw $exception->redirectTo(route('admin.connection-relays.index'));
        }

        try {
            $status = $this->imports->save($relay, (int) ($fields['relay_revision'] ?? 0), $fields['relay_configuration'], $fields['relay_type'], $fields['display_name'] ?? null);
        } catch (ValidationException $exception) {
            // Keep only the verified Owner's submitted draft in this private
            // response. Never flash plaintext or rebase a stale edit.
            if ($relay && isset($exception->errors()['relay_configuration']) && ! $request->expectsJson()) {
                return response()->view('admin.connection-relays.edit', [
                    'relay' => $relay,
                    'configuration' => $fields['relay_configuration'],
                    'name' => $fields['display_name'] ?? '',
                    'type' => $fields['relay_type'],
                    'errors' => (new ViewErrorBag)->put('default', new MessageBag($exception->errors())),
                ], 422);
            }

            throw $exception->redirectTo(route('admin.connection-relays.index'));
        }

        return redirect()->route('admin.connection-relays.index')->with('status', $status);
    }
}
