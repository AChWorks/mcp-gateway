(() => {
    'use strict';

    const initialized = new WeakMap();
    function claim(element, name) {
        const names = initialized.get(element) || new Set();
        if (names.has(name)) return false;
        names.add(name);
        initialized.set(element, names);
        return true;
    }

    function initEnrollment(root) {
    const form = root.querySelector('#target-create-form');
    if (!form || !claim(form, 'Enrollment')) return;
    const connector = form.querySelector('#connector_type');
    const shared = form.querySelector('[data-target-shared]');
    const panels = form.querySelectorAll('[data-connector-panel]');
    const actions = form.querySelector('[data-target-actions]');
    const preflight = form.querySelector('#target-endpoint-preflight');
    const staleNotice = form.querySelector('#target-preflight-stale');
    const sshMode = form.querySelector('#ssh_mode');

    // This is a time-of-check observation, never a future authorization. As
    // soon as the connector or any checked field changes, old success is stale.
    let preflightInvalidated = false;
    let checkedFields = null;
    if (preflight && preflight.dataset.checkedConnector) {
        try {
            checkedFields = JSON.parse(preflight.dataset.checkedFields || '{}');
        } catch (_) {
            preflightInvalidated = true;
        }
    }
    const syncPreflight = () => {
        if (!preflight || !preflight.dataset.checkedConnector) return;
        if (connector.value !== preflight.dataset.checkedConnector) preflightInvalidated = true;
        if (!checkedFields || !Object.entries(checkedFields).every(([name, value]) => {
            const field = Array.from(form.elements).find(el => el.name === name);
            return field && field.value === String(value);
        })) preflightInvalidated = true;
        if (preflightInvalidated) {
            preflight.hidden = true;
            if (staleNotice) staleNotice.hidden = false;
        }
    };
    Object.keys(checkedFields || {}).forEach(name => {
        const field = form.elements.namedItem(name);
        if (field) {
            field.addEventListener('input', syncPreflight);
            field.addEventListener('change', syncPreflight);
        }
    });

    const syncConnector = () => {
        const current = connector.value;
        shared.hidden = !current;
        shared.disabled = !current;
        actions.hidden = !current;
        panels.forEach(panel => {
            const active = panel.dataset.connectorPanel === current;
            panel.hidden = !active;
            panel.disabled = !active;
        });
        syncPreflight();
    };
    connector.addEventListener('change', syncConnector);
    sshMode?.addEventListener('change', () => {
        // A preflight for Direct/Manual must not remain visibly valid after
        // changing the SSH route, even when the real host/port are unchanged.
        preflightInvalidated = true;
        syncPreflight();
    });
    syncConnector();
    }

    function initSshEnrollment(root) {
    const form = root.querySelector('#target-create-form');
    if (!form || !claim(form, 'SshEnrollment')) return;
    const connector = form.querySelector('#connector_type');
    const method = form.querySelector('#ssh_auth_method');
    const trustedCheckbox = form.querySelector('input[name="ssh_trust_confirmed"]');
    const hostKey = form.querySelector('#ssh_host_key');
    const fingerprint = form.querySelector('#host_fingerprint');
    if (!method || !trustedCheckbox || !hostKey || !fingerprint) return;
    const routeMode = form.querySelector('#ssh_mode');
    // Without JS this selector is intentionally inert; mode links render a
    // server-owned POST action. Progressive behavior activates it in-place.
    if (routeMode) routeMode.disabled = false;
    const standardFields = form.querySelector('[data-ssh-standard]');
    const managedFields = form.querySelector('[data-ssh-managed]');
    const manualFields = form.querySelector('[data-ssh-reverse-route]');
    const routeValue = form.querySelector('[data-ssh-route-value]');
    const submit = form.querySelector('[data-target-submit]');
    const preflightAction = form.querySelector('[data-target-preflight]');
    const preflightHelp = form.querySelector('[data-target-preflight-help]');
    const initialSubmitLabel = submit?.textContent || '';
    const managedSubmitLabel = 'Create Pending Setup and installer command';

    const syncRoute = () => {
        const ssh = connector.value === 'ssh_direct';
        const managed = ssh && routeMode?.value === 'managed';
        const manual = ssh && routeMode?.value === 'manual';
        if (manualFields) {
            manualFields.hidden = !manual;
            manualFields.querySelectorAll('input').forEach(field => {
                field.disabled = !manual;
                field.required = manual;
            });
        }
        if (managedFields) {
            managedFields.hidden = !managed;
            managedFields.querySelectorAll('input').forEach(field => {
                field.disabled = !managed;
                field.required = managed;
            });
        }
        // One credential-confirmation field at a time. A switched Managed or
        // Manual Reverse mode owns its own actor confirmation and must not
        // submit the shared Relay password or an old Relay choice.
        const relaySelector = form.querySelector('#connection_relay_id');
        const relayPassword = form.querySelector('[data-relay-owner-password]');
        const relayPasswordGroup = form.querySelector('[data-relay-owner-group]');
        const mcpTransport = form.querySelector('[data-generic-mcp-transport]');
        const privateMcp = connector.value === 'generic_mcp' && mcpTransport?.value !== 'https';
        const relaySupported = Boolean(connector.value) && !managed && !manual && !privateMcp;
        const relaySection = form.querySelector('[data-target-relay]');
        if (relaySection) relaySection.hidden = !relaySupported;
        if (relaySelector) {
            relaySelector.disabled = !relaySupported;
            if (!relaySupported) relaySelector.value = '';
        }
        // Default connector enrollment requirements come from its adapter.
        const connectorRequiresPassword = Boolean(connector.selectedOptions[0]?.hasAttribute('data-enrollment-password-required'));
        const relayChosen = relaySupported && !connectorRequiresPassword && Boolean(relaySelector?.value);
        if (relayPasswordGroup) relayPasswordGroup.hidden = !relayChosen;
        if (relayPassword) {
            relayPassword.disabled = !relayChosen;
            relayPassword.required = relayChosen;
        }
        if (standardFields) standardFields.hidden = managed;
        if (routeValue) {
            routeValue.disabled = managed || !ssh;
            routeValue.value = manual ? 'reverse' : 'direct';
        }
        if (submit) {
            submit.textContent = managed ? managedSubmitLabel : (submit.dataset.standardLabel || initialSubmitLabel);
            submit.disabled = managed && form.dataset.managedReady !== 'true';
        }
        if (preflightAction) {
            preflightAction.hidden = managed || privateMcp;
            preflightAction.disabled = managed || privateMcp;
        }
        if (preflightHelp) preflightHelp.hidden = managed || privateMcp;
        form.action = managed ? form.dataset.managedAction : form.dataset.standardAction;
    };
    if (submit) {
        submit.dataset.standardLabel = routeMode?.value === 'managed' ? 'Register Target' : initialSubmitLabel;
    }
    routeMode?.addEventListener('change', () => {
        trustedCheckbox.checked = false;
        // Switching to Managed/Manual Reverse explicitly abandons any Relay
        // selection. Returning to Direct must never quietly reselect an old
        // intermediary and request its credential confirmation.
        if (routeMode.value !== 'direct') {
            const relaySelector = form.querySelector('#connection_relay_id');
            if (relaySelector) relaySelector.value = '';
        }
        syncRoute();
        syncAuthentication();
    });
    connector.addEventListener('change', syncRoute);
    form.querySelector('[data-generic-mcp-transport]')?.addEventListener('change', syncRoute);
    form.querySelector('#connection_relay_id')?.addEventListener('change', syncRoute);
    syncRoute();
    const syncAuthentication = () => {
        const current = method.value;
        const standard = routeMode?.value !== 'managed' && connector.value === 'ssh_direct';
        method.disabled = !standard;
        form.querySelectorAll('[data-ssh-secret]').forEach(group => {
            const active = group.dataset.sshSecret === current;
            group.hidden = !active;
            group.querySelectorAll('input, textarea').forEach(field => {
                field.disabled = !active || !standard;
                field.required = active && field.name !== 'ssh_passphrase';
            });
        });
    };
    method.addEventListener('change', syncAuthentication);
    connector.addEventListener('change', syncAuthentication);
    // If the server endpoint or pasted host key changes, prior user confirmation
    // is no longer meaningful. This is not a substitute for server-side checks.
    ['ssh_host', 'ssh_port', 'ssh_host_key'].forEach(name => {
        form.querySelector('[name="' + name + '"]').addEventListener('input', () => {
            trustedCheckbox.checked = false;
            if (name === 'ssh_host_key') fingerprint.textContent = '';
        });
    });
    form.querySelector('#show_host_fingerprint').addEventListener('click', async () => {
        const parts = hostKey.value.trim().split(/\s+/);
        fingerprint.textContent = '';
        if (parts.length !== 2 || !['ssh-ed25519', 'ssh-rsa', 'ecdsa-sha2-nistp256',
            'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521'].includes(parts[0])) {
            fingerprint.textContent = fingerprint.dataset.invalidMessage;
            return;
        }
        try {
            const decoded = atob(parts[1]);
            const bytes = Uint8Array.from(decoded, c => c.charCodeAt(0));
            const data = new DataView(bytes.buffer);
            const length = data.getUint32(0);
            if (bytes.length < 16 || length !== parts[0].length ||
                new TextDecoder().decode(bytes.subarray(4, 4 + length)) !== parts[0]) {
                throw new Error('invalid public key');
            }
            const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
            fingerprint.textContent = 'SHA256:' + btoa(String.fromCharCode(...digest)).replace(/=+$/, '');
        } catch (_) {
            fingerprint.textContent = fingerprint.dataset.unavailableMessage;
        }
    });
    syncAuthentication();
    }

    function initGenericMcpAuthentication(root) {
        root.querySelectorAll('[data-generic-mcp-fields]').forEach(panel => {
            if (!claim(panel, 'GenericMcpAuthentication')) return;
            const form = panel.closest('form');
            const transport = panel.querySelector('[data-generic-mcp-transport]');
            const select = panel.querySelector('[data-generic-mcp-auth]');
            const tokenGroup = panel.querySelector('[data-generic-mcp-token]');
            const token = tokenGroup?.querySelector('[data-generic-mcp-token-input]');
            const socketKind = panel.querySelector('[data-mcp-socket-kind]');
            const unixGroup = panel.querySelector('[data-mcp-unix-socket]');
            const socket = unixGroup?.querySelector('input');
            const passwordGroup = form.querySelector('[data-generic-mcp-enrollment-password]');
            const password = passwordGroup?.querySelector('input');
            const relay = form.querySelector('#connection_relay_id');
            const connector = form.querySelector('#connector_type');
            const sync = () => {
                const mode = transport.value;
                const active = !connector || connector.value === 'generic_mcp';
                const http = mode === 'https' || mode === 'ssh_http';
                panel.querySelectorAll('[data-mcp-modes]').forEach(group => {
                    const visible = group.dataset.mcpModes.split(' ').includes(mode);
                    group.hidden = !visible;
                    group.querySelectorAll('input,select,textarea').forEach(field => {
                        field.disabled = !active || !visible;
                        field.required = active && visible && field.hasAttribute('data-mcp-required');
                    });
                });
                if (unixGroup && socket) {
                    const unix = mode === 'ssh_http' && socketKind.value === 'unix';
                    unixGroup.hidden = !unix;
                    socket.disabled = !active || !unix;
                    socket.required = active && unix;
                }
                const oauthOption = select.querySelector('[data-mcp-public-oauth]');
                if (oauthOption) {
                    oauthOption.disabled = mode !== 'https';
                    oauthOption.hidden = mode !== 'https';
                    if (oauthOption.disabled && select.value === 'user_oauth') select.value = 'none';
                }
                const bearer = http && select.value === 'bearer';
                if (tokenGroup && token) {
                    tokenGroup.hidden = !bearer;
                    token.disabled = !active || !bearer;
                    token.required = active && bearer && token.hasAttribute('data-required-for-bearer');
                    if (!bearer) token.value = '';
                }
                if (passwordGroup && password) {
                    const needed = active && (mode !== 'https' || bearer || Boolean(relay?.value));
                    passwordGroup.hidden = !needed;
                    password.disabled = !needed;
                    password.required = needed;
                    if (!needed) password.value = '';
                }
            };
            transport.addEventListener('change', sync);
            select.addEventListener('change', sync);
            socketKind?.addEventListener('change', sync);
            relay?.addEventListener('change', sync);
            connector?.addEventListener('change', sync);
            sync();
        });
    }

    function initSshConfiguration(root) {
    const form = root.querySelector('#ssh-reconfiguration');
    if (!form || !claim(form, 'SshConfiguration')) return;
    const method = form.querySelector('#ssh_edit_auth_method');
    const trust = form.querySelector('input[name="ssh_trust_confirmed"]');
    const routeMode = form.querySelector('#ssh_edit_route_mode');
    const syncRoute = () => {
        const reverse = routeMode?.value === 'reverse';
        const routeFields = form.querySelector('[data-ssh-reverse-route]');
        if (routeFields) routeFields.hidden = !reverse;
        form.querySelectorAll('[data-ssh-reverse-route] input').forEach(field => {
            field.disabled = !reverse;
            field.required = reverse;
        });
    };
    routeMode?.addEventListener('change', () => {
        trust.checked = false;
        syncRoute();
    });
    syncRoute();
    const sync = () => {
        form.querySelectorAll('[data-edit-ssh-credential]').forEach(group => {
            const active = group.dataset.editSshCredential === method.value;
            group.hidden = !active;
            group.querySelectorAll('input,textarea').forEach(field => field.disabled = !active);
        });
    };
    method.addEventListener('change', sync);
    ['ssh_host','ssh_port','ssh_username','ssh_host_key'].forEach(name => {
        form.querySelector('[name="' + name + '"]').addEventListener('input', () => {
            trust.checked = false;
        });
    });
    sync();
    }

    function initUserRoleRestrictions(root) {
    const form = root.querySelector('[data-user-role-form]');
    if (!form || !claim(form, 'UserRoleRestrictions')) return;
    const role = form.querySelector('#role');
    const panel = form.querySelector('[data-user-role-restrictions]');
    if (!role || !panel) return;

    const choices = Array.from(panel.querySelectorAll('[data-user-role-choice]'));
    const sshChoices = choices.filter(choice => choice.hasAttribute('data-user-role-ssh-choice'));
    const unavailable = Array.from(panel.querySelectorAll('[data-user-role-unavailable-item]'));
    const sections = Array.from(panel.querySelectorAll('[data-user-role-section]'));
    const roleStatus = panel.querySelector('[data-user-role-summary]');
    const unavailablePanel = panel.querySelector('[data-user-role-unavailable]');
    const unavailableCount = panel.querySelector('[data-role-unavailable-count]');
    const ownerNote = panel.querySelector('[data-user-role-owner-note]');
    const checkedCount = form.querySelector('[data-user-checked-count]');
    const sshReview = form.querySelector('[data-user-role-ssh-review]');
    const state = form.querySelector('[data-user-permission-state]');

    const permitted = (element, selectedRole) =>
        selectedRole !== 'owner' && (element.dataset.allowedRoles || '').split(' ').includes(selectedRole);
    // Keep user intent separate from automatic deny-default initialization:
    // a temporarily disabled deliberate draft survives Role switching.
    const choiceBaselines = new WeakMap();
    choices.forEach(choice => {
        const checkbox = choice.querySelector('input[name="denied_permissions[]"]');
        choiceBaselines.set(checkbox, checkbox.checked);
    });

    // A Viewer/Owner account has no stored SSH Denies because its Role
    // excludes SSH already. On the FIRST in-form promotion to Operator/Admin,
    // preselect safe SSH Denies instead of suggesting three implicit grants.
    // After entry, keep the actual draft choices across later Role switches.
    let sshChoicesInitialized = sshChoices.some(choice => permitted(choice, role.value));
    const seedNewSshRole = () => {
        if (sshChoicesInitialized) return;
        const newlyEligible = sshChoices.filter(choice => permitted(choice, role.value));
        if (!newlyEligible.length) return;
        newlyEligible.forEach(choice => {
            const checkbox = choice.querySelector('input[name="denied_permissions[]"]');
            checkbox.checked = true;
            // This is a safety default, not an unsaved edit by the user.
            choiceBaselines.set(checkbox, true);
        });
        sshChoicesInitialized = true;
    };

    const sync = (changed) => {
        const current = role.value;
        const owner = current === 'owner';
        let eligible = 0, denied = 0;
        choices.forEach(choice => {
            const allowed = permitted(choice, current);
            const checkbox = choice.querySelector('input[name="denied_permissions[]"]');
            choice.hidden = !allowed;
            checkbox.disabled = !allowed;
            if (allowed) {
                eligible++;
                if (checkbox.checked) denied++;
            }
        });
        unavailable.forEach(item => { item.hidden = owner || permitted(item, current); });
        sections.forEach(section => {
            section.hidden = !Array.from(section.querySelectorAll('[data-user-role-choice]'))
                .some(choice => !choice.hidden);
        });
        const excluded = choices.length - eligible;
        ownerNote.hidden = !owner;
        unavailablePanel.hidden = owner;
        unavailableCount.textContent = String(excluded);
        const roleName = role.selectedOptions[0]?.textContent.trim() || current;
        roleStatus.textContent = owner ? panel.dataset.roleOwnerSummary
            : panel.dataset.roleSummaryTemplate
                .replace(':role', roleName).replace(':eligible', String(eligible))
                .replace(':unavailable', String(excluded));

        if (sshReview) {
            const show = current === 'operator' || current === 'administrator';
            sshReview.hidden = !show;
            sshReview.querySelectorAll('input').forEach(input => { input.disabled = !show; });
        }
        if (changed && state) {
            state.dataset.userPermissionState = 'editing';
            state.textContent = state.dataset.userDraftMessage;
        }
        if (checkedCount) {
            // Failed saves flash submitted input and are NOT persisted. An
            // initializer must never re-label that unsaved draft Saved/Defaults.
            const stateName = state?.dataset.userPermissionState;
            const unsaved = changed || stateName === 'editing' || stateName === 'submitted';
            const template = unsaved ? checkedCount.dataset.pendingTemplate : checkedCount.dataset.statusTemplate;
            checkedCount.textContent = template.replace(':count', String(denied));
        }
    };
    const initializedDefaultDenies = new Set(choices.filter(choice => permitted(choice, role.value)));
    role.addEventListener('change', () => {
        seedNewSshRole();
        choices.filter(choice => choice.hasAttribute('data-user-role-default-deny')
            && permitted(choice, role.value) && !initializedDefaultDenies.has(choice)).forEach(choice => {
            const checkbox = choice.querySelector('input[name="denied_permissions[]"]');
            checkbox.checked = true;
            choiceBaselines.set(checkbox, true);
            initializedDefaultDenies.add(choice);
        });
        const reviewedRole = form.querySelector('[name="generic_mcp_reviewed_role"]');
        if (reviewedRole) reviewedRole.value = role.value;
        sync(true);
    });
    panel.addEventListener('change', event => {
        if (event.target.matches('input[name="denied_permissions[]"]')) {
            const checkbox = event.target;
            if (checkbox.checked !== choiceBaselines.get(checkbox)) {
                checkbox.dataset.adminStagedEdit = 'true';
            } else {
                delete checkbox.dataset.adminStagedEdit;
            }
            sync(true);
        }
    });
    sync(false);
    }

    function initOperationsEditor(root) {
        const form = root.querySelector('[data-operations-editor]');
        if (!form || !claim(form, 'OperationsEditor')) return;
        const categories = Array.from(form.querySelectorAll('[data-operations-category]'));
        const links = Array.from(form.querySelectorAll('[data-operations-link]'));
        const summary = form.querySelector('[data-operations-draft-summary]');
        const categoryOf = node => node?.closest('[data-operations-category]');
        const show = category => {
            if (!categories.includes(category)) return;
            categories.forEach(panel => { panel.hidden = panel !== category; });
            links.forEach(link => {
                if (link.dataset.operationsLink === category.dataset.operationsCategory) {
                    link.setAttribute('aria-current', 'location');
                } else link.removeAttribute('aria-current');
            });
        };
        const fromHash = () => {
            try {
                return categoryOf(document.getElementById(decodeURIComponent(location.hash.slice(1))));
            } catch { return null; }
        };
        const refreshDraft = () => {
            let total = 0;
            categories.forEach(category => {
                const count = Array.from(category.querySelectorAll('[data-admin-saved-value]')).filter(input =>
                    input.validity.badInput || input.value !== input.dataset.adminSavedValue).length;
                total += count;
                const link = links.find(link => link.dataset.operationsLink === category.dataset.operationsCategory);
                const marker = link?.querySelector('[data-operations-change-count]');
                if (marker) {
                    marker.hidden = count === 0;
                    marker.textContent = count ? marker.dataset.label.replace(':count', String(count)) : '';
                }
            });
            summary.textContent = total ? summary.dataset.changes.replace(':count', String(total)) : summary.dataset.noChanges;
        };
        // Visibility never changes successful controls or the authoritative
        // settings revision. Native invalid events precede submit and focus.
        let revealingInvalid = false;
        form.addEventListener('invalid', event => {
            if (revealingInvalid) {
                if (categoryOf(event.target)?.hidden) event.preventDefault();
                return;
            }
            revealingInvalid = true;
            // Chromium may checkpoint microtasks between individual invalid
            // events in one native validation pass. Keep the first invalid
            // category visible until that entire browser task has finished.
            setTimeout(() => { revealingInvalid = false; }, 0);
            show(categoryOf(event.target));
        }, true);
        form.addEventListener('gateway:admin-reveal-fragment', event => show(categoryOf(event.target)));
        form.addEventListener('input', refreshDraft);
        form.addEventListener('change', refreshDraft);
        const error = form.querySelector('[data-operations-category] [aria-invalid="true"]');
        show(categoryOf(error) || fromHash() || categories[0]);
        form.dataset.enhanced = '';
        summary.hidden = false;
        refreshDraft();
    }

    // Native hash changes (including direct fragment history) share the same
    // reveal hook as the Admin navigation guard; no extra history entries.
    window.addEventListener('hashchange', () => {
        try {
            document.getElementById(decodeURIComponent(location.hash.slice(1)))
                ?.dispatchEvent(new Event('gateway:admin-reveal-fragment', { bubbles: true }));
        } catch { /* Malformed fragment. */ }
    });

    function initSettings(root) {
    initOperationsEditor(root);
    root.querySelectorAll('[data-clear-setting]').forEach(button => {
        const input = root.getElementById(button.dataset.clearSetting);
        if (!input || !claim(button, 'reset')) return;
        button.hidden = false;
        button.addEventListener('click', () => {
            input.value = '';
            input.dispatchEvent(new Event('input', { bubbles: true }));
            input.focus();
        });
    });
    }
    function initRestFields(root) {
        root.querySelectorAll('[data-rest-fields]').forEach(fields => {
            if (!claim(fields, 'RestFields')) return;
            const auth = fields.querySelector('[data-rest-auth]');
            const spec = fields.querySelector('[data-rest-spec]');
            const docAuth = fields.querySelector('[data-rest-doc-auth]');
            const list = fields.querySelector('[data-rest-extra-list]');
            const template = fields.querySelector('[data-rest-extra-template]');
            const add = fields.querySelector('[data-rest-add]');
            let nextIndex = 1;
            const visibility = (group, attribute, value) => {
                const visible = group.getAttribute(attribute).split(' ').includes(value);
                group.hidden = !visible;
                group.querySelectorAll('input, select, textarea, button').forEach(el => { el.disabled = !visible; });
            };
            const bindExtra = row => {
                const mode = row.querySelector('[data-rest-extra-mode]');
                const remove = row.querySelector('[data-rest-remove]');
                const sync = () => {
                    row.querySelectorAll('[data-rest-extra-for]').forEach(group => visibility(group, 'data-rest-extra-for', mode.value));
                };
                mode.addEventListener('change', sync);
                remove.hidden = false;
                remove.addEventListener('click', () => { row.remove(); add.focus(); });
                sync();
            };
            list.querySelectorAll('[data-rest-extra]').forEach(bindExtra);
            add.hidden = false;
            add.addEventListener('click', () => {
                const fragment = template.content.cloneNode(true);
                fragment.querySelectorAll('[id], [for], [name]').forEach(el => {
                    ['id','for','name'].forEach(attr => {
                        if (el.hasAttribute(attr)) el.setAttribute(attr, el.getAttribute(attr).replaceAll('__INDEX__', String(nextIndex)));
                    });
                });
                nextIndex++;
                const row = fragment.querySelector('[data-rest-extra]');
                list.append(fragment);
                bindExtra(row);
                row.querySelector('select').focus();
            });
            const sync = () => {
                fields.querySelectorAll('[data-rest-auth-for]').forEach(group => visibility(group, 'data-rest-auth-for', auth.value));
                if (['bearer', 'basic', 'api_key'].includes(auth.value)) list.querySelectorAll('[data-rest-extra]').forEach(row => {
                    const mode = row.querySelector('[data-rest-extra-mode]');
                    row.querySelectorAll('[data-rest-extra-for]').forEach(group => visibility(group, 'data-rest-extra-for', mode.value));
                });
                fields.querySelectorAll('[data-rest-spec-for]').forEach(group => visibility(group, 'data-rest-spec-for', spec.value));
                if (spec.value === 'url') fields.querySelectorAll('[data-rest-doc-for]').forEach(group => visibility(group, 'data-rest-doc-for', docAuth.value));
            };
            auth.addEventListener('change', sync);
            spec.addEventListener('change', sync);
            docAuth.addEventListener('change', sync);
            sync();
        });
    }

    function initDiscoveryFilters(root) {
        root.querySelectorAll('[data-discovery-filters]').forEach(form => {
            if (!claim(form, 'DiscoveryFilters')) return;
            const scope = form.querySelector('[name="view"]');
            const category = form.querySelector('[data-discovery-category]');
            const input = category.querySelector('input');
            const retained = form.querySelector('[data-discovery-retained-category]');
            const sync = () => {
                // Retain any explicit filter draft, including while switching
                // scopes; the server remains authoritative about applicability.
                category.hidden = scope.value !== 'operations';
                retained.hidden = !category.hidden || !input.value;
                retained.textContent = retained.hidden ? '' : retained.dataset.label.replace(':category', input.value);
            };
            scope.addEventListener('change', sync);
            sync();
        });
    }

    function initRouteInventory(root) {
        root.querySelectorAll('[data-route-filters]').forEach(form => {
            if (form.dataset.ready) return;
            form.dataset.ready = 'true';
            form.querySelector(':scope > button[type="submit"]').hidden = true;
            form.querySelectorAll(':scope > select').forEach(select =>
                select.addEventListener('change', () => form.requestSubmit()));
            const search = form.querySelector('input[type="search"]');
            search.addEventListener('search', () => {
                if (!search.value) form.requestSubmit();
            });
        });
        const add = root.querySelector('#relay-add-heading');
        if (add) {
            add.addEventListener('gateway:admin-reveal-fragment', () => add.toggleAttribute('data-open', true));
        }
        const drawer = root.querySelector('[data-relay-drawer]');
        if (!drawer || drawer.matches(':modal')) return;
        const close = drawer.querySelector('[data-close-drawer]');
        const feedback = drawer.querySelector('[data-admin-feedback]');
        drawer.close();
        drawer.showModal();
        drawer.addEventListener('cancel', event => {
            event.preventDefault();
            close.click();
        });
        if (feedback) feedback.focus();
    }

    function initWebTls(root) {
        root.querySelectorAll('[data-web-tls]').forEach(box => {
            if (box.dataset.ready) return;
            const form = box.closest('form');
            const input = form.elements.namedItem(box.dataset.webTls);
            if (!input) return;
            box.dataset.ready = 'true';
            const api = box.dataset.apiField && form.elements.namedItem(box.dataset.apiField);
            const checkbox = box.querySelector('input[type=checkbox]');
            const origin = field => {
                try { return new URL(field.value).origin; } catch { return ''; }
            };
            let last = origin(input);
            function sync() {
                const current = origin(input);
                if (current !== last) {
                    checkbox.checked = true;
                    box.querySelector('[data-tls-origin]')?.remove();
                }
                last = current;
                const plain = current.startsWith('http:');
                box.hidden = !current || Boolean(api && current === origin(api));
                box.querySelector('label').hidden = plain;
                box.querySelector('[data-tls-warning]').hidden = !plain && checkbox.checked;
            }
            for (const field of [input, api, checkbox]) {
                if (field) field.addEventListener('input', sync);
            }
            sync();
        });
    }

    function init(root = document) {
        initWebTls(root);
        root.querySelectorAll('[data-guidance-examples][hidden]').forEach(box => {
            const field = box.closest('.field').querySelector('textarea');
            const select = box.querySelector('select');
            const button = box.querySelector('button');
            box.hidden = false;
            select.addEventListener('change', () => { button.disabled = !select.value; });
            button.addEventListener('click', event => {
                if (!event.isTrusted || !select.value || (field.value.trim() && !window.confirm('Replace current AI guidance with this example?'))) return;
                field.dataset.adminStagedEdit = 'true';
                field.value = select.value;
                field.dispatchEvent(new Event('input', { bubbles: true }));
                field.focus();
            });
        });
        initRouteInventory(root);
        initEnrollment(root);
        initSshEnrollment(root);
        initGenericMcpAuthentication(root);
        initRestFields(root);
        initDiscoveryFilters(root);
        initSshConfiguration(root);
        initSettings(root);
        initUserRoleRestrictions(root);
    }
    document.addEventListener('gateway:admin-ready', event => init(event.detail.root));
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', () => init(), { once: true });
    } else {
        init();
    }
})();
