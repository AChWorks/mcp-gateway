<?php

namespace App\Http\Controllers\Admin;

use App\Application\Access\AccessControl;
use App\Application\Access\AdministratorPasswordConfirmation;
use App\Application\Targets\ConnectionRelayAdministration;
use App\Application\Targets\ImportedRelayService;
use App\Application\Targets\TargetConnectorFailure;
use App\Domain\Access\GatewayPermission;
use App\Domain\Targets\Target;
use App\Http\Controllers\Controller;
use App\Infrastructure\Activity\ActivityRecorder;
use App\Infrastructure\Connectors\Relay\ConnectionRelay;
use App\Infrastructure\Connectors\Relay\ConnectionRelayOnboarding;
use App\Infrastructure\Connectors\Relay\RelayBridge;
use App\Infrastructure\Connectors\Relay\RelayEngine;
use App\Infrastructure\Connectors\SshDirect\SshHostKeyPin;
use App\Infrastructure\Connectors\SshDirect\SshRegisteredEndpoint;
use App\Models\User;
use App\Support\CorrelationId;
use Illuminate\Database\UniqueConstraintViolationException;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Gate;
use Illuminate\Validation\ValidationException;
use Illuminate\View\View;
use InvalidArgumentException;

final class ConnectionRelayController extends Controller
{
    public function __construct(private readonly ImportedRelayService $imports, private readonly RelayEngine $engine) {}

    public function index(Request $request, AccessControl $access, ConnectionRelayOnboarding $onboarding): View
    {
        Gate::authorize(GatewayPermission::SecurityManage->value);

        $user = $request->user();
        abort_unless($user instanceof User, 401);
        $filters = $request->validate([
            'search' => ['nullable', 'string', 'max:160'],
            'protocol' => ['nullable', 'string', 'max:32'],
            'status' => ['nullable', 'in:enabled,disabled,unavailable'],
            'page' => ['nullable', 'integer', 'min:1'],
            'manage' => ['nullable', 'ulid'],
            'assigned' => ['nullable', 'integer', 'min:1'],
        ]);
        $relays = ConnectionRelay::query()->orderBy('display_name')->orderBy('id')->get([
            'id', 'relay_id', 'display_name', 'local_socks_port', 'enabled', 'protocol', 'via_relay_id', 'via_generation',
        ]);
        $byId = $relays->keyBy('id');
        $unavailable = ConnectionRelay::unavailablePaths($relays);
        $needle = trim($filters['search'] ?? '');
        $matches = $relays->filter(static function (ConnectionRelay $relay) use ($filters, $byId, $needle, $unavailable): bool {
            $parent = $byId->get($relay->via_relay_id);

            return (empty($filters['protocol']) || $relay->protocolLabel() === $filters['protocol'])
                && (empty($filters['status']) || $relay->routingStatus($unavailable) === $filters['status'])
                && ($needle === '' || mb_stripos(implode(' ', [$relay->display_name, $relay->relay_id,
                    $relay->protocolLabel(), $parent?->display_name]), $needle) !== false);
        });
        $perPage = InventoryPageSize::resolve($request, 'relays');
        $page = min((int) ($filters['page'] ?? 1), max(1, (int) ceil($matches->count() / $perPage)));
        $selected = $filters['manage'] ?? old('relay_action_id');
        $managed = is_string($selected) && $byId->has($selected) ? ConnectionRelay::query()->find($selected) : null;
        $assigned = $managed ? $access->scopeTargets(Target::query(), $user)
            ->where('relay_record_id', $managed->id)->orderBy('display_name')->orderBy('id')
            ->simplePaginate(20, ['target_id', 'display_name'], 'assigned')->appends($filters) : null;
        unset($filters['manage'], $filters['assigned']);

        $used = $relays->keyBy('local_socks_port');
        $suggestedPort = 46081;
        while ($suggestedPort <= 60999 && $used->has($suggestedPort)) {
            $suggestedPort++;
        }

        return view('admin.connection-relays.index', [
            'suggestedPort' => $suggestedPort <= 60999 ? $suggestedPort : '',
            'relays' => $relays,
            'byId' => $byId, 'unavailable' => $unavailable,
            'filters' => $filters,
            'page' => $page, 'perPage' => $perPage, 'total' => $matches->count(),
            'rows' => $matches->forPage($page, $perPage),
            'protocols' => $relays->map(fn (ConnectionRelay $item): string => $item->protocolLabel())->unique()->sort(),
            'managed' => $managed, 'assigned' => $assigned,
            'dependents' => $relays->whereNotNull('via_relay_id')->groupBy('via_relay_id'),
            'commands' => $managed ? $onboarding->commands($managed) : null,
            'counts' => DB::table('targets')->whereNotNull('relay_record_id')
                ->selectRaw('relay_record_id, count(*) as total')
                ->groupBy('relay_record_id')->pluck('total', 'relay_record_id'),
        ]);
    }

    public function store(
        Request $request, AdministratorPasswordConfirmation $password, ActivityRecorder $activity,
        ConnectionRelayOnboarding $onboarding,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::SecurityManage->value);
        $fields = $request->validate($this->rules(), $this->routeMessages());
        $password->confirm($request);
        [$endpoint, $pin] = $this->validatedEndpointAndPin($fields);
        $this->assertUnique($fields);

        try {
            $relay = DB::transaction(static function () use ($fields, $endpoint, $pin, $activity, $onboarding): ConnectionRelay {
                $parent = ConnectionRelayAdministration::parentFor($fields['via_relay_id'] ?? null);
                $relay = new ConnectionRelay([
                    'via_relay_id' => $parent?->id,
                    'relay_id' => $fields['relay_id'],
                    'display_name' => $fields['display_name'],
                    'control_host' => $endpoint->host,
                    'control_port' => $endpoint->port,
                    'control_user' => $endpoint->username,
                    'control_host_key' => $pin->canonicalLine(),
                    'local_socks_port' => (int) $fields['local_socks_port'],
                ]);
                $relay->via_generation = $parent?->available() ? bin2hex(random_bytes(16)) : null;
                $relay->save();
                $onboarding->prepare($relay);
                $activity->recordRequired(CorrelationId::current(), 'connection-relay-register', 'success');

                return $relay;
            }, 3);
        } catch (UniqueConstraintViolationException) {
            $this->assertUnique($fields);
            throw ValidationException::withMessages(['relay' => __('Another Relay was saved concurrently. Refresh and retry.')]);
        }

        return redirect()->route('admin.connection-relays.index', ['manage' => $relay->id])
            ->with('status', __('Relay saved disabled. Follow the two complete server commands, test the local tunnel, and then enable the Relay.'));
    }

    public function toggle(
        Request $request, ConnectionRelay $relay, AdministratorPasswordConfirmation $password,
        ConnectionRelayAdministration $administration,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::SecurityManage->value);
        $fields = $request->validate([
            'relay_revision' => ['required', 'integer', 'min:1'],
            'enable' => ['required', 'in:0,1'],
        ]);
        $password->confirm($request);
        $revision = (int) $fields['relay_revision'];

        $enabled = $fields['enable'] === '1';
        if ($enabled && $relay->imported() && ! $relay->enabled) {
            return back()->with('status', $this->imports->enable($relay, $revision));
        }
        try {
            $changed = $administration->setEnabled($relay, $revision, $enabled);
        } catch (TargetConnectorFailure $exception) {
            throw ValidationException::withMessages([$exception->field ?? 'relay' => $exception->getMessage()]);
        }

        if ($relay->imported() && ! $this->engine->sync()) {
            return back()->with('status', __('Routing saved. Check the local Relay service to complete synchronization.'));
        }
        if (! $enabled) {
            return back()->with('status', $changed
                ? __('Relay disabled. Assigned Targets and their authorization are preserved; re-enable the Relay or change the route to restore network access.')
                : __('Relay was already disabled.'));
        }

        return back()->with('status', __('Relay enabled. Test the selected Target normally.'));
    }

    public function test(Request $request, ConnectionRelay $relay): RedirectResponse
    {
        Gate::authorize(GatewayPermission::SecurityManage->value);
        if ($relay->imported()) {
            return back()->with('status', $this->imports->test($relay));
        }
        if ($relay->via_relay_id !== null && ! RelayBridge::active($relay->id, $relay->via_generation)) {
            return back()->withErrors(['relay' => __('The upstream Relay is unavailable. Check it and run the current Gateway command for this connection.')]);
        }
        // The same simple listener check works before and after enabling.
        // Target-specific SSH/TLS credentials are tested on the Target page.
        $port = (int) $relay->local_socks_port;
        $number = 0;
        $message = '';
        $socket = @stream_socket_client('tcp://127.0.0.1:'.$port, $number, $message, 2);
        if (! is_resource($socket)) {
            return back()->withErrors(['relay' => __('Cannot reach the local SSH SOCKS5 tunnel. Start or reconnect the Relay and test again.')]);
        }
        try {
            stream_set_timeout($socket, 2);
            $written = fwrite($socket, "\x05\x01\x00");
            $reply = $written === 3 ? fread($socket, 2) : false;
        } finally {
            fclose($socket);
        }
        if ($reply !== "\x05\x00") {
            return back()->withErrors(['relay' => __('The local tunnel did not respond as SOCKS5. Check the SSH command and try again.')]);
        }

        return back()->with('status', __('Local Relay tunnel responded. Test SSH, SFTP or WordPress on the Target page to verify the full connection.'));
    }

    public function update(
        Request $request, ConnectionRelay $relay, AdministratorPasswordConfirmation $password,
        ActivityRecorder $activity,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::SecurityManage->value);
        abort_if($relay->imported(), 404);
        $fields = $request->validate([
            ...$this->rules(), 'relay_revision' => ['required', 'integer', 'min:1'],
        ], $this->routeMessages());
        $password->confirm($request);
        [$endpoint, $pin] = $this->validatedEndpointAndPin($fields);

        try {
            $changed = DB::transaction(static function () use ($relay, $fields, $endpoint, $pin, $activity): bool {
                $current = ConnectionRelay::query()->whereKey($relay->getKey())->lockForUpdate()->firstOrFail();
                if ($current->enabled || (int) $current->lifecycle_revision !== (int) $fields['relay_revision']) {
                    throw ValidationException::withMessages(['relay' => __('Disable this Relay and refresh before editing connection settings.')]);
                }
                if ($current->relay_id !== $fields['relay_id']) {
                    throw ValidationException::withMessages(['relay_id' => __('Relay ID is fixed. Create another Relay to use a different ID.')]);
                }
                if ((int) $current->lifecycle_revision >= 4294967295) {
                    throw ValidationException::withMessages(['relay_revision' => __('Relay revision is exhausted.')]);
                }
                $via = array_key_exists('via_relay_id', $fields) ? $fields['via_relay_id'] : $current->via_relay_id;
                $parent = ConnectionRelayAdministration::parentFor($via, $current->id);
                $values = [
                    'via_relay_id' => $parent?->id,
                    'display_name' => (string) $fields['display_name'],
                    'control_host' => $endpoint->host,
                    'control_port' => $endpoint->port,
                    'control_user' => $endpoint->username,
                    'control_host_key' => $pin->canonicalLine(),
                    'local_socks_port' => (int) $fields['local_socks_port'],
                ];
                if (ConnectionRelay::query()->whereKeyNot($current->getKey())
                    ->where('local_socks_port', $values['local_socks_port'])->exists()) {
                    throw ValidationException::withMessages(['local_socks_port' => __('This SOCKS5 port is already assigned.')]);
                }
                $old = $current->only(array_keys($values));
                if ($old == $values) {
                    return false;
                }
                DB::table('connection_relays')->where('id', $current->getKey())->update([
                    ...$values,
                    'via_generation' => $parent?->available() ? bin2hex(random_bytes(16)) : null,
                    'lifecycle_revision' => (int) $current->lifecycle_revision + 1,
                    'updated_at' => now(),
                ]);
                $activity->recordRequired(CorrelationId::current(), 'connection-relay-update', 'success');

                return true;
            }, 3);
        } catch (UniqueConstraintViolationException) {
            throw ValidationException::withMessages(['local_socks_port' => __('This SOCKS5 port was assigned concurrently. Refresh and retry.')]);
        }

        return redirect()->route('admin.connection-relays.index', ['manage' => $relay->id])
            ->with('status', $changed
                ? __('Relay updated. Restart its native SSH tunnel with the current settings, then test and enable.')
                : __('No Relay settings changed.'));
    }

    public function rename(
        Request $request, ConnectionRelay $relay, AdministratorPasswordConfirmation $password,
        ConnectionRelayAdministration $administration,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::SecurityManage->value);
        $fields = $request->validate([
            'display_name' => ['required', 'string', 'max:160'],
            'relay_revision' => ['required', 'integer', 'min:1'],
        ]);
        $password->confirm($request);

        $administration->rename($relay, (int) $fields['relay_revision'], $fields['display_name']);

        return redirect()->route('admin.connection-relays.index', ['manage' => $relay->id])
            ->with('status', __('Relay name updated without interrupting its connection.'));
    }

    public function destroy(
        Request $request, ConnectionRelay $relay, AdministratorPasswordConfirmation $password,
        ActivityRecorder $activity,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::SecurityManage->value);
        $fields = $request->validate([
            'relay_revision' => ['required', 'integer', 'min:1'],
            'confirm_relay_id' => ['required', 'string', 'max:64'],
        ]);
        $password->confirm($request);

        DB::transaction(static function () use ($relay, $fields, $activity): void {
            $current = ConnectionRelay::query()->whereKey($relay->getKey())->lockForUpdate()->firstOrFail();
            if ((int) $current->lifecycle_revision !== (int) $fields['relay_revision']) {
                throw ValidationException::withMessages(['relay_revision' => __('Relay settings changed. Refresh and retry.')]);
            }
            if (! hash_equals($current->relay_id, (string) $fields['confirm_relay_id'])) {
                throw ValidationException::withMessages(['confirm_relay_id' => __('Type the exact Relay ID to confirm.')]);
            }
            if ($current->enabled) {
                throw ValidationException::withMessages(['relay' => __('Disable the Relay first.')]);
            }
            if (DB::table('targets')->where('relay_record_id', $current->getKey())->exists()) {
                throw ValidationException::withMessages(['relay' => __('Reassign or detach assigned Targets first.')]);
            }
            if (ConnectionRelay::query()->where('via_relay_id', $current->id)->lockForUpdate()->first()) {
                throw ValidationException::withMessages(['relay' => __('Change the dependent Relays to another route before deleting this Relay.')]);
            }
            $current->delete();
            $activity->recordRequired(CorrelationId::current(), 'connection-relay-delete-registration', 'success');
        }, 3);

        if ($relay->imported()) {
            $this->engine->sync();

            return redirect()->route('admin.connection-relays.index')->with('status', __('Relay and saved configuration removed.'));
        }

        return redirect()->route('admin.connection-relays.index')
            ->with('status', __('Relay removed from Gateway. Stop the old SSH tunnel separately if it is still running; no intermediary connection is required.'));
    }

    /** @param array<string,mixed> $fields
     * @return array{SshRegisteredEndpoint,SshHostKeyPin}
     */
    private function validatedEndpointAndPin(array $fields): array
    {
        try {
            $endpoint = SshRegisteredEndpoint::fromInput(
                (string) $fields['control_host'], (int) $fields['control_port'], (string) $fields['control_user'],
            );
        } catch (InvalidArgumentException) {
            throw ValidationException::withMessages(['control_host' => __('Enter a valid Relay SSH hostname or IP address.')]);
        }
        try {
            $pin = SshHostKeyPin::fromLine((string) $fields['control_host_key']);
        } catch (InvalidArgumentException) {
            throw ValidationException::withMessages(['control_host_key' => __('Enter the independently verified public SSH host key.')]);
        }

        return [$endpoint, $pin];
    }

    /** @param array<string,mixed> $fields */
    private function assertUnique(array $fields): void
    {
        if (ConnectionRelay::query()->where('relay_id', $fields['relay_id'])->exists()) {
            throw ValidationException::withMessages(['relay_id' => __('This Relay ID is already in use.')]);
        }
        if (ConnectionRelay::query()->where('local_socks_port', (int) $fields['local_socks_port'])->exists()) {
            throw ValidationException::withMessages(['local_socks_port' => __('This local SOCKS5 port is already in use.')]);
        }
    }

    public function prepare(
        Request $request, ConnectionRelay $relay, AdministratorPasswordConfirmation $password,
        ConnectionRelayOnboarding $onboarding, ActivityRecorder $activity,
    ): RedirectResponse {
        Gate::authorize(GatewayPermission::SecurityManage->value);
        abort_if($relay->imported(), 404);
        $fields = $request->validate(['relay_revision' => ['required', 'integer', 'min:1']]);
        $password->confirm($request);

        DB::transaction(static function () use ($relay, $fields, $onboarding, $activity): void {
            $locked = ConnectionRelay::query()->whereKey($relay->getKey())->lockForUpdate()->firstOrFail();
            if ((int) $locked->lifecycle_revision !== (int) $fields['relay_revision']) {
                throw ValidationException::withMessages(['relay_revision' => __('Relay settings changed. Refresh and retry.')]);
            }
            if ($locked->login_public_key !== null) {
                return;
            }
            $onboarding->prepare($locked);
            $activity->recordRequired(CorrelationId::current(), 'connection-relay-prepare-onboarding', 'success');
        }, 3);

        return redirect()->route('admin.connection-relays.index', ['manage' => $relay->id])
            ->with('status', __('Two complete Relay setup commands are ready. Run the Relay command first.'));
    }

    /** @return array<string, string> */
    private function routeMessages(): array
    {
        return ['via_relay_id.*' => __('Choose an available Relay or select Direct.')];
    }

    /** @return array<string,array<int,string>> */
    private function rules(): array
    {
        return [
            'relay_id' => ['required', 'string', 'max:64', 'regex:/^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/D'],
            'display_name' => ['required', 'string', 'max:160'],
            'via_relay_id' => ['nullable', 'string', 'ulid'],
            'control_host' => ['required', 'string', 'max:253'],
            'control_port' => ['required', 'integer', 'min:1', 'max:65535'],
            'control_user' => ['required', 'string', 'max:128', 'regex:/^[a-zA-Z0-9_][a-zA-Z0-9_.+-]{0,127}$/D'],
            'control_host_key' => ['required', 'string', 'max:4096'],
            'local_socks_port' => ['required', 'integer', 'min:46000', 'max:60999'],
        ];
    }
}
