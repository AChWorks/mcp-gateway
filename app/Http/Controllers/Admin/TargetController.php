<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\AccessControl;
use App\Application\Access\AdministratorPasswordConfirmation;
use App\Application\Access\OperationAdmission;
use App\Application\Admin\TargetConnectorAdmin;
use App\Application\Admin\TargetConnectorAdminPresenter;
use App\Application\Admin\TargetHealthAdmin;
use App\Application\Admin\TargetRoutes;
use App\Application\Targets\SshManagedReverseEnrollmentService;
use App\Application\Targets\SshManagedReverseHostReadiness;
use App\Application\Targets\TargetConnectorFailure;
use App\Application\Targets\TargetConnectorRegistry;
use App\Application\Targets\TargetEnrollmentPreflight;
use App\Application\Targets\TargetInventory;
use App\Application\Targets\TargetTransportBinding;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Domain\Targets\TargetConnectionState;
use App\Domain\Targets\TargetCredential;
use App\Http\Controllers\Controller;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\GenericMcp\GenericMcpTargetConfig;
use App\Infrastructure\Connectors\GenericMcp\PrivateMcpBinding;
use App\Infrastructure\Connectors\GenericMcp\PrivateMcpNativeTransport;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\Relay\ConnectionRelayRoutes;
use App\Infrastructure\Connectors\Relay\ConnectionRelayUnavailable;
use App\Infrastructure\Connectors\SshDirect\SshManagedReverseEnrollment;
use App\Infrastructure\Connectors\SshDirect\SshManagedReverseGateway;
use App\Models\User;
use App\Support\CorrelationId;
use App\Support\OperationDiagnostics;
use App\Support\TargetFormInput;
use DomainException;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Support\ViewErrorBag;
use Illuminate\Validation\Rule;
use Illuminate\Validation\ValidationException;
use Illuminate\View\View;
use LogicException;
use RuntimeException;

final class TargetController extends Controller
{
    public function index(Request $request, TargetRoutes $routes, TargetInventory $inventory, TargetConnectorAdmin $connectorAdmin, TargetConnectorRegistry $connectors, AccessControl $access): View
    {
        Gate::authorize(GatewayPermission::TargetsView->value);
        $user = $request->user();
        abort_unless($user instanceof User, 401);

        $validated = $request->validate([
            'search' => ['nullable', 'string', 'max:160'],
            'connection_state' => ['nullable', 'string', Rule::enum(TargetConnectionState::class)],
            'page' => ['nullable', 'integer', 'min:1'],
            'connector_type' => ['nullable', 'string', Rule::in($connectors->types())],
            'needs_review' => ['nullable', 'boolean'],
            'route' => ['nullable', 'in:relay,direct,reverse,private'],
            'check' => ['nullable', 'in:verified,unverified,failed,unavailable'],
        ]);

        $page = (int) ($validated['page'] ?? 1);
        $search = $this->trimmed($validated['search'] ?? null);
        $state = $this->trimmed($validated['connection_state'] ?? null);
        $connectorType = $this->trimmed($validated['connector_type'] ?? null);
        $needsReview = $request->boolean('needs_review');

        $pageData = $inventory->adminPage($user, $page, $search, $state, $connectorType, needsReview: $needsReview,
            route: $validated['route'] ?? null, check: $validated['check'] ?? null, pageSize: InventoryPageSize::resolve($request, 'targets'));
        $presentations = $connectorAdmin->inventory($pageData['items']);
        $pageIds = array_map(static fn (Target $target): string => (string) $target->getKey(), $pageData['items']);
        // Page-only presentation, using the same scoped permission policy as
        // individual admission. The mutation still reauthorizes independently.
        $manageableIds = $pageIds === [] ? [] : $access
            ->scopeTargets(Target::query(), $user, GatewayPermission::TargetsOperationsManage)
            ->whereIn('id', $pageIds)->pluck('id')->all();

        return view('admin.targets.index', [
            'inventory' => $pageData,
            'routes' => $routes->present($user, $pageData['items']),
            'presentations' => $presentations,
            'manageableTargets' => array_fill_keys($manageableIds, true),
            'filters' => [
                'route' => $validated['route'] ?? null, 'check' => $validated['check'] ?? null,
                'search' => $search, 'connection_state' => $state,
                'connector_type' => $connectorType, 'needs_review' => $needsReview,
            ],
            'connectorOptions' => array_combine($connectors->types(), array_map($connectorAdmin->label(...), $connectors->types())),
            'connectionStates' => TargetConnectionState::cases(),

        ]);
    }

    public function create(
        Request $request, TargetConnectorAdmin $connectorAdmin, SshManagedReverseHostReadiness $readiness,
        ConnectionRelayRoutes $relays, TargetConnectorRegistry $connectors,
    ): View {
        Gate::authorize(GatewayPermission::TargetsCreate->value);

        $options = $connectorAdmin->options();
        $definitions = [];
        foreach (array_keys($options) as $type) {
            $definitions[] = $connectorAdmin->forType($type)?->definition();
        }
        $requested = $request->query('connector_type');
        $selected = is_string($requested) && array_key_exists($requested, $options) ? $requested : '';
        $requestedMode = $request->query('ssh_mode', 'direct');
        $sshMode = in_array($requestedMode, ['direct', 'managed', 'manual'], true)
            ? $requestedMode : 'direct';

        // An approved host setup is infrastructure readiness, not the user's role.
        // The enrollment service independently rechecks it at POST admission.
        $gateway = SshManagedReverseGateway::query()->find(1);
        $managedState = $readiness->assess($gateway)['state'];

        return view('admin.targets.create', [
            'connectorOptions' => $options,
            'connectorDefinitions' => $definitions,
            'passwordRequiredTypes' => array_values(array_filter(array_keys($options),
                fn (string $type): bool => $connectors->forType($type)->registrationRequiresPassword([]))),
            'selectedConnector' => $selected,
            'sshMode' => $sshMode,
            'managedReady' => $managedState === 'Ready',
            'managedReadinessState' => $managedState,
            'connectionRelays' => $relays->selectable(),
            'mcpSshTargets' => $request->user() instanceof User && array_key_exists(GenericMcpTargetConfig::TYPE, $options)
                ? app(PrivateMcpBinding::class)->eligibleTargets($request->user()) : collect(),
            'mcpNativeAvailable' => PrivateMcpNativeTransport::available(),
        ]);
    }

    /**
     * One authenticated enrollment preflight path for all supported connector
     * families. Each adapter opts in and owns its protocol validation; neither
     * submitted field names nor a connector label can choose an arbitrary probe.
     */
    public function preflight(Request $request, TargetConnectorRegistry $connectors, ConnectionRelayRoutes $relays, TargetConnectorAdmin $connectorAdmin): RedirectResponse
    {
        Gate::authorize(GatewayPermission::TargetsCreate->value);

        $adapter = null;
        $presenter = null;
        $selected = $request->input('connector_type');
        $query = is_string($selected) && in_array($selected, $connectors->types(), true)
            ? ['connector_type' => $selected] : [];
        if ($selected === 'ssh_direct'
            && ($request->input('ssh_route_mode') === 'reverse' || $request->input('ssh_mode') === 'manual')) {
            // The no-JS selector is disabled: the submitted reverse route is
            // authoritative for recovering the visible Manual enrollment mode.
            $query['ssh_mode'] = 'manual';
        }

        try {
            TargetFormInput::resetMovedPreferences($request);
            $choice = $request->validate([
                'connector_type' => ['required', Rule::in($connectors->types())],
            ]);
            $adapter = $connectors->forType((string) $choice['connector_type']);
            $presenter = $connectorAdmin->forType($adapter->type());
            if (! $adapter instanceof TargetEnrollmentPreflight) {
                throw ValidationException::withMessages([
                    'connector_type' => __('This connector does not support endpoint preflight.'),
                ]);
            }
            $definition = $presenter?->definition();
            $validated = $request->validate(
                [...ConnectionRelayRoutes::selectionRules(), ...$adapter->preflightRules()],
                $definition->validationMessages ?? [],
                $definition->validationAttributes ?? [],
            );
            $selectedRelay = $validated['connection_relay_id'] ?? null;
            if (is_string($selectedRelay) && $selectedRelay !== '') {
                try {
                    $relays->selected($selectedRelay);
                } catch (ConnectionRelayUnavailable) {
                    throw ValidationException::withMessages([
                        'connection_relay_id' => __('Selected Relay is disabled or no longer exists.'),
                    ]);
                }
            }
        } catch (ValidationException $exception) {
            if ($request->expectsJson()) {
                throw $exception;
            }

            return redirect()->route('admin.targets.create', $query)
                ->withInput($this->safeOldInput($request, $presenter))
                ->withErrors($exception->errors())
                ->with('target_preflight_validation_failed', true);
        }

        try {
            $checked = $adapter->preflight($validated);
            $result = [
                'ok' => true,
                'message' => $checked->message,
                'limitation' => is_string($validated['connection_relay_id'] ?? null)
                    && $validated['connection_relay_id'] !== ''
                    ? $checked->limitation.' '.__('This check does not verify the selected Relay control tunnel or remote Target authentication.')
                    : $checked->limitation,
                'checked_subject' => $checked->checkedSubject,
                'checked_connector' => $adapter->type(),
                'checked_fields' => [
                    ...$checked->checkedFields,
                    ...(is_string($validated['connection_relay_id'] ?? null)
                        && $validated['connection_relay_id'] !== ''
                        ? ['connection_relay_id' => $validated['connection_relay_id']] : []),
                ],
            ];
        } catch (TargetConnectorFailure $exception) {
            $code = $exception->reason ?? 'invalid_input';
            // DNS is an observation, never a remote operation. No new Target,
            // credential or authorized connection is created, even on success.
            $context = [
                ...$exception->diagnostics,
                'pre_dispatch' => true,
                'retry_safe' => true,
            ];
            $reference = OperationDiagnostics::failure('target-endpoint-preflight-'.$adapter->type(), $code, null, $context);
            $result = [
                'ok' => false,
                'message' => $exception->getMessage(),
                'next_step' => OperationDiagnostics::nextStep($code, $context),
                'reference' => $reference,
            ];
        }

        return redirect()->route('admin.targets.create', $query)
            ->withInput($this->safeOldInput($request, $presenter))
            ->with('target_endpoint_preflight', $result);
    }

    public function store(
        Request $request,
        TargetConnectorRegistry $connectors,
        AccessControl $access,
        AdministratorPasswordConfirmation $confirmation,
        TargetConnectorAdmin $connectorAdmin,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::TargetsCreate->value);
        $user = $request->user();
        abort_unless($user instanceof User, 401);

        // Validate the actual connector type before its own fields. This avoids
        // making unrelated connector fields mandatory for every new adapter.
        $adapter = null;
        $presenter = null;
        $selected = $request->input('connector_type');
        $createQuery = is_string($selected) && in_array($selected, $connectors->types(), true)
            ? ['connector_type' => $selected] : [];
        if ($selected === 'ssh_direct'
            && ($request->input('ssh_route_mode') === 'reverse' || $request->input('ssh_mode') === 'manual')) {
            // Preserve Manual mode after a rejected native/no-JS registration;
            // never render a Reverse-specific error under Direct-only fields.
            $createQuery['ssh_mode'] = 'manual';
        }
        try {
            TargetFormInput::resetMovedPreferences($request);
            $choice = $request->validate([
                'connector_type' => ['required', Rule::in($connectors->types())],
            ]);
            $adapter = $connectors->forType((string) $choice['connector_type']);
            $presenter = $connectorAdmin->forType($adapter->type());
            if ($adapter->type() === 'ssh_direct' && $request->input('ssh_mode') === 'managed') {
                throw ValidationException::withMessages([
                    'ssh_mode' => __('For Managed Reverse SSH, open the selected Managed connection mode and use Create Pending Setup. No Target was registered.'),
                ]);
            }
            $definition = $presenter?->definition();
            $validated = $request->validate([
                'target_id' => ['required', 'string', 'max:64', 'regex:/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/D'],
                'display_name' => ['required', 'string', 'max:160'],
                'ai_guidance' => ['nullable', 'string', 'max:'.Target::AI_GUIDANCE_MAX_LENGTH,
                    'not_regex:/[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F\\x7F]/'],
                ...ConnectionRelayRoutes::selectionRules(),
                ...$adapter->registrationRules(),
            ],
                $definition->validationMessages ?? [],
                $definition->validationAttributes ?? [],
            );
            // Reauthenticate the actor for credential/route enrollment; the
            // adapter still enforces approved infrastructure and trust binding.
            if (! empty($validated['connection_relay_id']) || $adapter->registrationRequiresPassword($validated)) {
                $confirmation->confirm($request);
            }
        } catch (ValidationException $exception) {
            // No SSH private key, password or passphrase in session old input.
            // Preserve JSON validation behavior for API-shaped requests.
            if ($request->expectsJson()) {
                throw $exception;
            }

            $context = ['failure_origin' => 'gateway_admission', 'failure_stage' => 'admission', 'pre_dispatch' => true];
            $reference = OperationDiagnostics::failure('target-registration', 'invalid_input', null, $context);

            return redirect()->route('admin.targets.create', $createQuery)
                ->withInput($this->safeOldInput($request, $presenter))
                ->withErrors($exception->errors())
                ->with('diagnostic_code', 'invalid_input')
                ->with('diagnostic_context', $context)
                ->with('diagnostic_reference', $reference);
        }

        try {
            $target = $adapter->register($validated, $user, app(OperationAdmission::class)->globalGuard($user, GatewayPermission::TargetsCreate));
        } catch (TargetConnectorFailure $exception) {
            $code = $exception->reason ?? 'registration_rejected';
            // An adapter can establish whether an outbound request happened;
            // this connector-neutral boundary cannot. In particular, WP
            // discovery may have received an HTTP response already.
            $context = [
                'failure_origin' => 'unknown',
                'failure_stage' => 'operation',
                ...$exception->diagnostics,
            ];
            $reference = OperationDiagnostics::failure('target-registration', $code, null, $context);

            return redirect()->route('admin.targets.create', $createQuery)
                ->withInput($this->safeOldInput($request, $presenter))
                ->withErrors([$exception->field ?? 'target_id' => $exception->getMessage()])
                ->with('diagnostic_code', $code)
                ->with('diagnostic_context', OperationDiagnostics::safeContext($context))
                ->with('diagnostic_reference', $reference);
        }

        // Creator attribution is reachability only when the Owner explicitly
        // enabled self-created scope; connector/role/deny ceilings remain intact.
        if (! $access->allows($user, GatewayPermission::TargetsView, $target)) {
            return redirect()->route(Gate::allows(GatewayPermission::TargetsView->value)
                ? 'admin.targets.index'
                : 'admin.targets.create')
                ->with('status', ($presenter?->registrationStatus() ?? __('Target registered.')).' '.__(
                    'Target :id was registered but is outside your permitted scope. Ask an Owner to assign access before using it.',
                    ['id' => $target->target_id],
                ));
        }

        return redirect()->route('admin.targets.show', ['target' => $target->target_id])
            ->with('status', $presenter?->registrationStatus() ?? __('Target registered.'));
    }

    public function show(Target $target, Request $request, TargetRoutes $routes, TargetConnectorRegistry $connectors, TargetConnectorAdmin $connectorAdmin, TargetHealthAdmin $health): View
    {
        Gate::authorize(GatewayPermission::TargetsView->value, $target);

        $user = $request->user();
        abort_unless($user instanceof User, 401);
        $id = $target->getKey();

        $canRemoveSafely = ! TargetCredential::query()->where('target_record_id', $id)->exists()
            && ! $connectors->hasPendingDeletion($target)
            && ! SshManagedReverseEnrollment::query()->where('target_record_id', $id)
                ->where(static fn ($query) => $query->where('state', '!=', 'revoked')->orWhere('publication_pending', true))->exists()
            && ! in_array($target->getAttribute('connection_state'), [
                TargetConnectionState::Connected,
                TargetConnectionState::Pending,
                TargetConnectionState::Reassigning,
            ], true);

        $presenter = $connectorAdmin->forType($target->connector_type);
        $details = $presenter?->details($target) ?? [];

        return view('admin.targets.show', [
            'target' => $target,
            'path' => $routes->present($user, [$target])[$target->target_id],
            'health' => $health->forTargets([$target])[$target->target_id],
            'connectorUi' => $presenter?->definition(),
            'canRemoveSafely' => $canRemoveSafely,
            ...$details,
            'recovery' => $connectorAdmin->recovery($target, $details),
        ]);
    }

    public function edit(
        Target $target, TargetConnectorRegistry $connectors, TargetConnectorAdmin $connectorAdmin,
        ConnectionRelayRoutes $relays, TargetTransportBinding $relayBindings,
    ): View {
        $canEdit = Gate::allows(GatewayPermission::TargetsUpdate->value, $target);
        $canConfigure = Gate::allows(GatewayPermission::TargetsConfigure->value, $target);
        abort_unless($canEdit || $canConfigure, 403);

        $adapter = $canConfigure ? $connectors->availableForTarget($target) : null;

        $presenter = $connectorAdmin->forType($target->connector_type);
        $details = $adapter === null ? [] : ($presenter?->details($target) ?? []);
        $hasConfig = $presenter?->hasConfiguration($details) ?? false;
        $configurationRevision = $hasConfig ? ($details['editConfigurationRevision'] ?? null) : null;
        if ($hasConfig && ! is_string($configurationRevision)) {
            throw new LogicException('Connector editor did not provide its configuration snapshot revision.');
        }
        $configurationDraftStale = $configurationRevision !== null
            && $this->reconcileConfigurationDraft(request(), $configurationRevision);

        return view('admin.targets.edit', [
            'target' => $target,
            'configurationRevision' => $configurationRevision,
            'configurationDraftStale' => $configurationDraftStale,
            'connectorUi' => $presenter?->definition(),
            'connectionRelays' => $canConfigure ? $relays->selectable() : collect(),
            'selectedRelay' => ! $canConfigure || $target->getAttribute('relay_record_id') === null ? null
                : ConnectionRelay::query()
                    ->find($target->getAttribute('relay_record_id')),
            'routeRevision' => $canConfigure && ! (($details['genericMcpConfig'] ?? null)?->isPrivate() ?? false)
                ? $relayBindings->revision($target) : null,
            'mcpSshTargets' => $canConfigure && $target->connector_type === GenericMcpTargetConfig::TYPE && request()->user() instanceof User
                ? app(PrivateMcpBinding::class)->eligibleTargets(request()->user()) : collect(),
            'mcpNativeAvailable' => PrivateMcpNativeTransport::available(),
            ...$details,
        ]);
    }

    private function reconcileConfigurationDraft(Request $request, string $revision): bool
    {
        $submitted = $request->old('configuration_revision');
        if ($submitted === null || (is_string($submitted) && hash_equals($revision, $submitted))) {
            return false;
        }

        // Even a form rejected before its revision was checked (for example
        // validation or password confirmation) must not acquire a newer
        // revision when its previous draft is rendered after another save.
        $request->session()->forget('_old_input');
        $errors = $request->session()->get('errors', new ViewErrorBag);
        $bag = $errors->getBag('default');
        if (! $bag->has('configuration_revision')) {
            $bag->add('configuration_revision', __('Connection settings changed or the submitted revision was invalid. The previous draft was not applied. Review the current settings.'));
        }
        $errors->put('default', $bag);
        view()->share('errors', $errors);

        return true;
    }

    public function update(Request $request, Target $target): RedirectResponse
    {
        Gate::authorize(GatewayPermission::TargetsUpdate->value, $target);
        $validated = $request->validate([
            'display_name' => ['required', 'string', 'max:160'],
            'ai_guidance' => ['nullable', 'string', 'max:'.Target::AI_GUIDANCE_MAX_LENGTH,
                'not_regex:/[\\x00-\\x08\\x0B\\x0C\\x0E-\\x1F\\x7F]/'],
        ]);

        DB::transaction(static function () use ($target, $validated): void {
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            $fields = ['display_name' => (string) $validated['display_name']];
            if (array_key_exists('ai_guidance', $validated)) {
                $value = $validated['ai_guidance'];
                $fields['ai_guidance'] = is_string($value) && trim($value) !== '' ? trim($value) : null;
            }
            $locked->forceFill($fields)->save();
        });

        return redirect()->route('admin.targets.show', ['target' => $target->target_id])
            ->with('status', __('Target details updated.'));
    }

    public function destroy(
        Request $request, Target $target, ActivityRecorder $activity, TargetConnectorRegistry $connectors,
        SshManagedReverseEnrollmentService $reverseEnrollments,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::TargetsRemove->value, $target);
        $request->validate(['confirm_remove' => ['required', 'in:yes']]);
        $actor = $request->user();
        abort_unless($actor instanceof User, 403);
        $authorize = app(OperationAdmission::class)->targetGuard($actor, $target, [GatewayPermission::TargetsRemove]);

        try {
            DB::transaction(static function () use ($target, $activity, $connectors, $authorize, $reverseEnrollments): void {
                $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
                abort_unless($authorize(), 403);
                $id = $locked->getKey();

                if (TargetCredential::query()->where('target_record_id', $id)->exists()
                    || $connectors->hasPendingDeletion($locked)
                    || in_array($locked->getAttribute('connection_state'), [
                        TargetConnectionState::Connected,
                        TargetConnectionState::Pending,
                        TargetConnectionState::Reassigning,
                    ], true)
                    || ! $reverseEnrollments->prepareTargetRemovalLocked($locked)) {
                    throw new DomainException('connection_cleanup_required');
                }

                $activity->recordRequired(CorrelationId::current(), 'target-remove', 'success', $locked);
                if (! $locked->delete()) {
                    throw new RuntimeException('target_delete_failed');
                }
            });
        } catch (DomainException) {
            return back()->withErrors([
                'target' => __('Disconnect and reconcile any pending connector credential or authorization before removing the Target.'),
            ]);
        }

        return redirect()->route('admin.targets.index')
            ->with('status', __('Target removed.'));
    }

    /**
     * Last-resort scoped removal: erase this Target ONLY from Gateway.
     *
     * Never attempt a remote revoke or claim its success. Cascading deletes
     * remove local credentials, intents, configurations and scoped ACLs;
     * the required activity snapshot survives the deleted Target record.
     * No provider I/O occurs under the Target lock (or at all).
     */
    public function forget(
        Request $request,
        Target $target,
        ActivityRecorder $activity,
        AdministratorPasswordConfirmation $confirmation,
        SshManagedReverseEnrollmentService $reverseEnrollments,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::TargetsRemove->value, $target);

        $validated = $request->validate([
            'confirm_target_id' => ['required', 'string', 'max:64'],
            'confirm_local_only' => ['required', 'in:yes'],
            'confirm_remote_revocation_unknown' => ['required', 'in:yes'],
        ]);
        if (! hash_equals($target->target_id, (string) $validated['confirm_target_id'])) {
            throw ValidationException::withMessages([
                'confirm_target_id' => __('Type the exact Target ID to confirm local removal.'),
            ]);
        }
        $actor = $confirmation->confirm($request);
        $authorize = app(OperationAdmission::class)->targetGuard($actor, $target, [GatewayPermission::TargetsRemove]);
        DB::transaction(static function () use ($target, $activity, $authorize, $reverseEnrollments): void {
            // Lock the original immutable record before the current grant
            // and local credential removal decision.
            $locked = Target::query()->whereKey($target->getKey())->lockForUpdate()->firstOrFail();
            abort_unless($authorize(), 403);
            // A local-only forget must not leave a live control key installed in
            // the host reader file after the enrollment DB row cascades away.
            if (! $reverseEnrollments->prepareTargetRemovalLocked($locked)) {
                throw ValidationException::withMessages([
                    'target' => __('Revoke the managed Reverse SSH route first. Forgetting locally cannot silently leave its host control key active.'),
                ]);
            }

            $activity->recordRequired(
                CorrelationId::current(),
                'target-forget-local',
                'success',
                $locked,
                'remote_revocation_unverified',
            );
            if (! $locked->delete()) {
                throw new RuntimeException('target_local_delete_failed');
            }
        });

        return redirect()->route('admin.targets.index')
            ->with('status', __('Target removed from this Gateway. Remote WordPress OAuth authorization or SSH access was NOT revoked. Revoke it separately at the remote service if still applicable.'));
    }

    /** @return array<string, mixed> */
    private function safeOldInput(
        Request $request,
        ?TargetConnectorAdminPresenter $presenter,
    ): array {
        // Allowlist replayable fields; new connector secrets stay private by
        // default even when the connector introduces an unfamiliar form field.
        return TargetFormInput::replayable($request, [
            'connector_type',
            'ssh_mode',
            'target_id',
            'display_name',
            'ai_guidance',
            'connection_relay_id',
            ...($presenter?->safeOldInputFields() ?? []),
        ]);
    }

    private function trimmed(?string $text): ?string
    {
        $trimmed = $text === null ? null : trim($text);

        return $trimmed === '' ? null : $trimmed;
    }
}
