<article class="target-subsection relay-management" aria-labelledby="relay-title-{{ $relay->id }}">
    <div class="section-heading">
        <div>
            <div class="route-identity">
                @include('admin.route-icon', ['icon'=>$relay->protocolLabel()])
                <h3 id="relay-title-{{ $relay->id }}">{{ $relay->display_name }}</h3>
            </div>
            <p class="relay-state" role="status"><span class="badge {{ !isset($unavailable[$relay->id]) ? 'badge-success' : 'badge-neutral' }}">{{ !isset($unavailable[$relay->id]) ? __('Enabled for Targets') : ($relay->enabled ? __('Unavailable') : __('Disabled for Targets')) }}</span> <span class="field-help">{{ __('This status is a routing setting, not proof that the local tunnel is running.') }}</span></p>
        </div>
    </div>
    <dl class="summary-list summary-grid">
        <div><dt>{{ __('Relay ID') }}</dt><dd><code>{{ $relay->relay_id }}</code></dd></div>
        @if ($relay->imported())
            <div><dt>{{ __('Protocol') }}</dt><dd>{{ $relay->protocolLabel() }}</dd></div>
        @else
        @if ($relay->via_relay_id !== null)
            <div><dt>{{ __('Via Relay') }}</dt><dd>{{ $byId->get($relay->via_relay_id)?->display_name ?? __('Unavailable') }}
                @if (! $relay->via_generation)<span class="badge badge-neutral">{{ __('Upstream unavailable') }}</span>@endif
            </dd></div>
        @endif
        <div><dt>{{ __('Relay SSH') }}</dt><dd><code>{{ $relay->control_user.'@'.$relay->control_host.':'.$relay->control_port }}</code></dd></div>
        @endif
        <div><dt>{{ __('Local SOCKS5') }}</dt><dd><code>127.0.0.1:{{ $relay->local_socks_port }}</code></dd></div>
        @if ($dependents->has($relay->id))
            <div><dt>{{ __('Used by Relays') }}</dt><dd>{{ $dependents->get($relay->id)->pluck('display_name')->join(', ') }}</dd></div>
        @endif
        <div><dt>{{ __('Assigned Targets') }}</dt><dd>{{ $counts[$relay->id] ?? 0 }}</dd></div>
    </dl>
    @if ($assigned->isNotEmpty() || $assigned->previousPageUrl())
        <section id="assigned-targets">
            <h4>{{ __('Assigned Targets') }}</h4>
            @foreach ($assigned as $item)
                <a class="route-link" href="{{ route('admin.targets.show', $item->target_id) }}">{{ $item->display_name }} ›</a>
            @endforeach
            @if ($assigned->previousPageUrl()) <a href="{{ $assigned->previousPageUrl() }}">{{ __('Previous') }}</a> @endif
            @if ($assigned->nextPageUrl()) <a href="{{ $assigned->nextPageUrl() }}">{{ __('Next') }}</a> @endif
        </section>
    @endif
    <h4>{{ __('Actions') }}</h4>

    @if ($relay->imported())
        @include('admin.connection-relays.partials.imported')
    @else
    <details class="target-help-details relay-setup-details"  @if ($commands === null) open @endif >
        <summary>{{ __('Two-command Relay setup (no open terminal required)') }}</summary>
        @if ($commands !== null)
            <p class="field-help">{{ __('Run exactly one complete command on each indicated host. Start with the Relay host, then the Gateway host. The Gateway command installs a persistent OpenSSH service that survives terminal close and host reboot; private keys never appear in this page.') }}</p>
            <ol class="relay-setup-steps">
                <li>
                    <div class="field">
                        <label for="relay-peer-{{ $relay->id }}">{{ __('On the intermediary Relay server (SSH account setup)') }}</label>
                        <div class="field-control-actions">
                            <textarea id="relay-peer-{{ $relay->id }}" readonly spellcheck="false" dir="ltr" rows="7">{{ $commands['relay'] }}</textarea>
                            <div class="action-row"><button type="button" class="button button-secondary" data-copy-command="relay-peer-{{ $relay->id }}">{{ __('Copy Relay command') }}</button><output role="status" aria-live="polite" data-copy-status-for="relay-peer-{{ $relay->id }}"></output></div>
                        </div>
                        <p class="field-help">{{ __('Sets up this Relay account’s authorized public login key. Use a trusted shell on the Relay server; the account and SSHD forwarding must already be available.') }}</p>
                    </div>
                </li>
                <li>
                    <div class="field">
                        <label for="relay-connect-{{ $relay->id }}">{{ __('On the Gateway server (install and start persistent tunnel)') }}</label>
                        <div class="field-control-actions">
                            <textarea id="relay-connect-{{ $relay->id }}" readonly spellcheck="false" dir="ltr" rows="3">{{ $commands['gateway'] }}</textarea>
                            <div class="action-row"><button type="button" class="button button-secondary" data-copy-command="relay-connect-{{ $relay->id }}">{{ __('Copy Gateway command') }}</button><output role="status" aria-live="polite" data-copy-status-for="relay-connect-{{ $relay->id }}"></output></div>
                        </div>
                        <p class="field-help">{{ __('Installs the exact registered Relay identity, pinned server key and automatic service startup. No manual SSH key copy, systemd editing or foreground tunnel is needed. If an old manual tunnel already occupies this port, stop that exact process before running this command.') }}</p>
                    </div>
                </li>
            </ol>
            <p class="field-help">{{ __('After both commands succeed, Test local Relay connection and verify SSH/SFTP or WordPress on the actual Target. Enabled is a routing choice, not a live host health probe.') }}</p>
        @else
            <p class="field-help">{{ __('This Relay was registered before the two-command setup. Prepare a new encrypted Gateway client key and matching public-key command. Your existing manual tunnel is not stopped by this action.') }}</p>
            <details name="relay-action" class="target-help-details" @if ($errors->any() && old('relay_action') === 'prepare') open @endif>
                <summary>{{ __('Prepare setup commands') }}</summary>
                <form method="post" class="form-stack" action="{{ route('admin.connection-relays.prepare', ['relay' => $relay->id]) }}">
                    @csrf
                    <input type="hidden" name="relay_action" value="prepare">
                    <input type="hidden" name="relay_action_id" value="{{ $relay->id }}">
                    <input type="hidden" name="relay_revision" value="{{ $relay->lifecycle_revision }}">
                    <div class="field">
                        <label for="relay-prepare-password-{{ $relay->id }}">{{ __('Current Owner password') }}</label>
                        <input id="relay-prepare-password-{{ $relay->id }}" type="password" name="current_password" data-admin-requires-intent autocomplete="current-password" maxlength="255" required>
                    </div>
                    <button class="button button-secondary" type="submit">{{ __('Prepare the two complete setup commands') }}</button>
                </form>
            </details>
        @endif
    </details>

    <form method="post" class="form-stack" action="{{ route('admin.connection-relays.test', ['relay' => $relay->id]) }}">
        @csrf
        <button class="button button-secondary" type="submit">{{ __('Test local Relay connection') }}</button>
        <p class="field-help">{{ __('Checks the local SOCKS5 tunnel, even while this Relay is disabled. Test the actual SSH/SFTP/WordPress connection on each Target separately.') }}</p>
    </form>

    @endif
    <details name="relay-action" class="target-help-details" @if ($errors->any() && old('relay_action') === 'toggle') open @endif>
        <summary>{{ $relay->enabled ? __('Disable Relay') : __('Enable Relay for Targets') }}</summary>
        <form method="post" class="form-stack" action="{{ route('admin.connection-relays.toggle', ['relay' => $relay->id]) }}">
            @csrf
            <input type="hidden" name="relay_action" value="toggle">
            <input type="hidden" name="relay_action_id" value="{{ $relay->id }}">
            <input type="hidden" name="relay_revision" value="{{ $relay->lifecycle_revision }}">
            <input type="hidden" name="enable" value="{{ $relay->enabled ? '0' : '1' }}">
            <div class="field">
                <label for="relay-toggle-password-{{ $relay->id }}">{{ __('Current Owner password') }}</label>
                <input id="relay-toggle-password-{{ $relay->id }}" type="password" name="current_password" data-admin-requires-intent autocomplete="current-password" maxlength="255" required>
            </div>
            <button class="button {{ $relay->enabled ? 'button-secondary' : 'button-primary' }}" type="submit">{{ $relay->enabled ? __('Disable Relay') : __('Enable Relay for Targets') }}</button>
        </form>
    </details>

    <details name="relay-action" class="target-help-details" @if ($errors->any() && old('relay_action') === 'rename' && old('relay_action_id') === (string) $relay->getKey()) open @endif >
        <summary>{{ __('Rename Relay') }}</summary>
        <form method="post" class="form-stack" action="{{ route('admin.connection-relays.rename', ['relay' => $relay->id]) }}" autocomplete="off">
            @csrf
            <input type="hidden" name="relay_action" value="rename">
            <input type="hidden" name="relay_action_id" value="{{ $relay->getKey() }}">
            @method('PUT')
            <input type="hidden" name="relay_revision" value="{{ $relay->lifecycle_revision }}">
            <div class="field">
                <label for="relay-name-{{ $relay->id }}">{{ __('Display name') }}</label>
                <input id="relay-name-{{ $relay->id }}" type="text" name="display_name" value="{{ $relay->display_name }}" maxlength="160" autocomplete="off" data-admin-manual-entry data-admin-server-value="{{ $relay->display_name }}" required>
            </div>
            <div class="field">
                <label for="relay-rename-password-{{ $relay->id }}">{{ __('Current Owner password') }}</label>
                <input id="relay-rename-password-{{ $relay->id }}" type="password" name="current_password" data-admin-requires-intent autocomplete="current-password" maxlength="255" required>
            </div>
            <button class="button button-secondary" type="submit">{{ __('Save display name') }}</button>
        </form>
    </details>

    @if (! $relay->enabled)
        @unless ($relay->imported())
        <details name="relay-action" class="target-help-details" @if ($errors->any() && old('relay_action') === 'edit' && old('relay_action_id') === (string) $relay->getKey()) open @endif >
            <summary>{{ __('Edit Relay connection') }}</summary>
            <p class="field-help">{{ __('Change the host, SSH account, pinned host key or local port. After saving, rerun the two displayed host commands to reconcile the persistent SSH service. Assigned Targets stay selected and can be retested normally.') }}</p>
            <form class="form-stack" method="post" action="{{ route('admin.connection-relays.update', ['relay' => $relay->id]) }}" autocomplete="off"
                @if (old('edit_relay_id') === (string) $relay->getKey()) data-admin-restored-draft @endif>
                @csrf
            <input type="hidden" name="relay_action" value="edit">
            <input type="hidden" name="relay_action_id" value="{{ $relay->getKey() }}">
                @method('PUT')
                <input type="hidden" name="relay_revision" value="{{ $relay->lifecycle_revision }}">
                <input type="hidden" name="edit_relay_id" value="{{ $relay->getKey() }}">
                @include('admin.connection-relays.partials.fields', ['prefix' => 'edit-'.$relay->id, 'editing' => true])
                <div class="field">
                    <label for="relay-edit-password-{{ $relay->id }}">{{ __('Current Owner password') }}</label>
                    <input id="relay-edit-password-{{ $relay->id }}" type="password" name="current_password" data-admin-requires-intent autocomplete="current-password" maxlength="255" required>
                </div>
                <button class="button button-primary" type="submit">{{ __('Save Relay settings') }}</button>
            </form>
        </details>

        @endunless
        @if ((int) ($counts[$relay->id] ?? 0) === 0 && ! $dependents->has($relay->id))
            <details name="relay-action" class="target-help-details" @if ($errors->any() && old('relay_action') === 'delete' && old('relay_action_id') === (string) $relay->getKey()) open @endif >
                <summary>{{ __('Delete Relay') }}</summary>
                <p class="field-help">{{ $relay->imported() ? __('This removes the saved configuration and the Relay registration.') : __('This removes the Gateway record. Stop its old SSH tunnel separately if it is still running. No connection to the intermediary is required to delete the record.') }}</p>
                <form method="post" class="form-stack" action="{{ route('admin.connection-relays.destroy', ['relay' => $relay->id]) }}" autocomplete="off">
                    @csrf
            <input type="hidden" name="relay_action" value="delete">
            <input type="hidden" name="relay_action_id" value="{{ $relay->getKey() }}">
                    @method('DELETE')
                    <input type="hidden" name="relay_revision" value="{{ $relay->lifecycle_revision }}">
                    <div class="field">
                        <label for="relay-confirm-delete-{{ $relay->id }}">{{ __('Type Relay ID to confirm: :id', ['id' => $relay->relay_id]) }}</label>
                        <input id="relay-confirm-delete-{{ $relay->id }}" type="text" name="confirm_relay_id" maxlength="64" required autocomplete="off" spellcheck="false">
                    </div>
                    <div class="field">
                        <label for="relay-delete-password-{{ $relay->id }}">{{ __('Current Owner password') }}</label>
                        <input id="relay-delete-password-{{ $relay->id }}" type="password" name="current_password" data-admin-requires-intent autocomplete="current-password" maxlength="255" required>
                    </div>
                    <button class="button button-danger" type="submit">{{ __('Delete Relay') }}</button>
                </form>
            </details>
        @elseif ($dependents->has($relay->id))
            <p class="field-help">{{ __('Change the dependent Relays to another route before deleting this Relay.') }}</p>
        @else
            <p class="field-help">{{ __('Reassign or detach :count Target(s) before deleting this Relay.', ['count' => $counts[$relay->id]]) }}</p>
            <a href="{{ route('admin.targets.index') }}">{{ __('Manage Targets') }}</a>
        @endif
    @elseif (! $relay->imported())
        <p class="field-help">{{ __('Disable this Relay before editing or deleting it. Existing Target settings are retained.') }}</p>
    @endif
</article>
