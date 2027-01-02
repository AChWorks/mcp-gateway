# Connection Relays

**Version scope:** Use the generated installer only on a verified, officially published v3 installation. The two complete host commands use native OpenSSH and systemd. For remaining real-host acceptance, see [#328](https://github.com/AChWorks/mcp-gateway/issues/328).

## Import a configuration

After upgrading to a release that includes this feature, install the optional Relay service **once on the Gateway**. Existing SSH Relays continue using their existing services. In the verified application root, run the following command with host authorization.

```sh
sudo bash resources/relay/install.sh
```

This uses the owner of `storage/framework/views` and the PHP CLI on PATH. To select the actual non-root PHP worker and a matching PHP CLI explicitly, use e.g. `sudo bash resources/relay/install.sh www-data /usr/bin/php`. The installer needs Linux, systemd, runuser, curl, tar, sha256sum, a writable application storage directory, and network and temporary disk space for the Go build. On x86-64 and ARM64 it fetches the checksum-pinned official Go toolchain in a disposable build directory. Other architectures need a compatible installed Go. It builds as the worker using the locked modules, writes a private executable under `storage/app/private`, and enables `mcp-gateway-config-relays.service`. No PHP web request uses sudo. Use a dedicated worker account and keep the application, storage, backups and APP_KEY private.

1. Open **Connectivity → Connection Relays → Add Relay**. Leave **Auto-detect** selected or select a format. Paste the configuration. Use the optional display name to override the imported label. Enter the current Owner password, confirm and select **Save Relay**.
2. Paste one VLESS, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard (`wg://`, `wireguard://`, or a client profile), SOCKS5 or HTTP proxy link. Explicit HTTP and SOCKS5 also accept `[user:password@]host:port`. Percent-encode reserved characters in URL credentials. Use a trusted network for plain proxies. HTTP CONNECT requires the upstream to permit the Target port.
3. An Xray outbound object or a JSON document with a single supported proxy outbound also works. Select the intended outbound yourself when a document has multiple proxy routes. This is an outbound importer using libXray's supported share formats. It does not run a client application, routing rules, scripts, local file references, arbitrary listeners, or WireGuard hooks. WireGuard uses the in-process network stack and leaves host routes unchanged. Check AllowedIPs and UDP reachability.
4. The engine tests TLS through the proposed local listener against the host and port of `APP_URL` (or `GATEWAY_RELAY_PROBE_URL`). Use a trusted HTTPS origin reachable through the intended routes. The probe keeps certificate verification and sends no HTTP request. A valid new profile that fails this test stays disabled. Fix connectivity and use **Enable Relay for Targets** to test and enable. A malformed or ambiguous import reports a validation error. If the engine itself is unavailable, restore it before importing.
5. Select the Relay on each intended Target. Use the real Target verification separately. A successful probe establishes only reachability to that probe host. Config changes never authorize access to a Target.
6. To read or edit the original text, choose **View and edit configuration**, confirm the Owner password and select **Show configuration**. The resulting private page contains the full secret. Close it after use. Saving requires confirmation. A failed replacement preserves the stored profile. A successful change switches the port and local credential together, advances affected Target epochs and keeps deliberately disabled routes disabled. No other Relay needs a restart. To remove one, disable it, detach its Targets, then confirm deletion.

**Operations.** The service uses one process. Each route has a separate authenticated loopback SOCKS5 listener. Each Xray core has exactly one proxy outbound. Equivalent WireGuard profiles share the same device to avoid taking over each other's peer session. When a WireGuard replacement with changed settings fails after handshake, the engine refreshes the affected outbound for a new handshake on the saved route. In-flight streams on that peer may need to reconnect. For independent WireGuard routes use separate peer identities. Two different active configurations using the same client identity on the same peer can compete for that peer's replies. The private control socket lives in `storage/framework`. On start, after a change and periodically, Gateway reconciles enabled encrypted records with the running service. Inspect `systemctl status mcp-gateway-config-relays.service` and run `php artisan gateway:relay-sync` as the worker to retry. Check the local port and worker permissions if a route fails to restore. The service never kills a foreign listener. Target identity and DNS checks remain in Gateway.

**Updates and removal.** Re-run the installer from the verified release after engine source or dependency changes. This restarts imported routes. To retire the service, disable the imported routes, detach or reassign affected Targets, verify the unit marker and installation path, then stop and disable that exact unit. Remove only its managed unit file and private executable and reload systemd. Preserve a matched application, database and key backup for rollback. Normal SSH tunnel services and login keys have a separate lifecycle.

## SSH Relay routing

Gateway PHP → localhost SOCKS5 → native OpenSSH on the Gateway → existing intermediary SSHD → the selected Target (SSH/SFTP, WordPress HTTPS/OAuth/MCP, or ArvanCloud HTTPS/OpenAPI/API). Multiple Targets of different connector types may share one intermediary. Relay selection, storage, enable/disable and route revision are shared Target infrastructure, not connector-owned permissions. Target creators may select any enabled Relay; scoped configuration editors may change a Target route using their own current Gateway password. Global Relay setup remains Owner-controlled. Shared Target transport binding changes, Disable and Enable use one transaction-owned mutation with a common transport revision. Both availability transitions advance the affected Targets’ revisions; no-op saves do not. A Preview or undispatched queued operation captured before or during Disable requires fresh approval after restoration, including if the intermediary settings changed while disabled. Existing completed/dispatched history is not rewritten. Route changes clear current path verification and fence undispatched work, but preserve SSH login, API keys, WordPress OAuth credentials and pending remote-operation intents. No contact with the old route or new authorization is required. Exact remote outcomes already dispatched can still commit to the same protocol intent and identity. Disabling a Relay blocks network use without revoking Target authorization. The next newly admitted operation uses the selected available route. A Target never silently falls back to Direct. The existing fixed Reverse listener forwards a specific SSH endpoint; it is not a general HTTP/SOCKS proxy.

## First-time SSH setup

1. On the intended Relay server, confirm that an existing SSH account and the selected port permit SSH key login and TCP forwarding. Get the server's **public SSH host key** using its trusted local console; for an existing Ed25519 SSHD key, run:
   ```bash
   sudo awk '{print $1, $2}' /etc/ssh/ssh_host_ed25519_key.pub
   ```
   Compare its SHA256 fingerprint independently before trusting it. A network scan alone is not identity verification. This key identifies the SSHD server; it is **not** the Gateway client login key.
2. In **Connectivity → Connection Relays**, enter Relay ID, name, SSH endpoint/port, existing Unix username, verified public **server** host key, and unused Gateway-local SOCKS5 port. Save as Owner. The Gateway generates an Ed25519 client **login** keypair; its private half remains encrypted with the Gateway APP_KEY and never appears on the page or in the two commands. For a Relay registered before this feature, use the Owner-approved **Prepare the two complete setup commands** button; it does not modify an existing running tunnel.
3. Copy **Command 1 — run on Relay server** and run it in a trusted shell on the intermediary. It installs the generated public **client** login key into that existing account's authorized_keys, without overwriting other entries or changing the system SSHD.
4. Copy **Command 2 — run on Gateway server** and run it in a trusted shell on the Gateway, never on the intermediary. It selects an already-installed compatible PHP CLI and runs the Gateway's own Artisan installer with sudo. This reads the encrypted login key locally, writes a protected SSH identity and independently pinned server key under /etc/mcp-gateway-relays/ID, installs an OpenSSH systemd service, starts it and enables startup after reboot. Neither command requires a manual key copy between machines or an open terminal afterward.
5. Select **Test local Relay connection**, then **Enable Relay for Targets**, and verify the actual Target separately with its own connector-specific identity/authentication check. An Enabled registration is only a route choice; local SOCKS5 success is not Target authentication.

### Prerequisites and expected failures

The Relay host must already have SSHD, the named Unix account, permission for public-key login, and TCP forwarding. The Gateway host must already have OpenSSH client, an application-compatible CLI PHP, a functioning systemd service manager and the appropriate sudo rights. The two commands do not install/change SSHD, firewall or user accounts. Missing prerequisites generate explicit errors; do not claim unattended setup where they are absent.

**Port conflict:** A pre-existing manually started foreground SSH tunnel may still use the selected SOCKS5 port. On initial installation **and reinstallation**, the Gateway installer checks the real local TCP listening socket against the active systemd OpenSSH service and its process. It does not trust a generic SOCKS5 greeting from some other program. When a foreign listener occupies the expected port, stop only that exact identified process, verify the port is free, and rerun the single Gateway command. The installer will not terminate the foreign process automatically.

## Operating and removing an SSH Relay

- A successful persistent service is named mcp-gateway-relay-ID.service on the **Gateway** host. It starts after reboot and restarts on ordinary SSH process failure. Inspect its exact status and logs with systemctl status and journalctl -u when diagnosing issues.
- To edit routing details, Disable Relay in Admin, edit the endpoint/host key/port and rerun the applicable complete commands. The Gateway command is idempotent and updates its **own** service configuration. Always independently verify a changed SSHD host key.
- Disable in Gateway Admin blocks new routed Target operations but deliberately does **not** stop the host SSH service; existing Target selections remain. This distinction prevents silent Direct fallback.
- To permanently delete a Relay record, Disable it and deliberately detach/reassign its Targets, then confirm exact ID and Owner password. A successful Gateway DB deletion does **not** assert that any host service or authorized_keys entry was removed, or require contacting the intermediary. Stop and remove the exact known host-owned service, key and authorized_keys entry separately under authorized host maintenance, without touching unrelated services or keys.
- Existing pre-v2.6 experimental helper/firewall/root-owned host resources, if installed, are not managed by this new native OpenSSH flow. Identify and reconcile them separately; never blindly delete live host-owned files.

### Exact host-owned cleanup and rollback

**Run only during separately authorized host maintenance, after disabling the Relay and detaching/reassigning its Targets.** On the **Gateway host**, replace `<relay-id>` below with the exact existing registration ID (not the display name). Before any deletion, identify the real unit and verify its first line is exactly `# Managed by MCP Gateway Relay <relay-id>`, its `FragmentPath` is the expected `/etc/systemd/system/mcp-gateway-relay-<relay-id>.service`, and the private-key directory belongs to that Relay. If any ownership/path differs, **stop this procedure** rather than deleting it.

```bash
id='<relay-id>'
unit="mcp-gateway-relay-${id}.service"
sudo systemctl show "$unit" -p FragmentPath -p ActiveState -p MainPID
sudo systemctl cat "$unit"
sudo ls -ld "/etc/mcp-gateway-relays/$id"
sudo ls -l "/etc/mcp-gateway-relays/$id"
```

Once verified and authorized, stop and disable **only that unit** using `sudo systemctl disable --now "$unit"`. Confirm that `sudo systemctl is-active "$unit"` no longer reports active and its exact SOCKS port is no longer owned by that service. Then remove **only** the identified unit file (`/etc/systemd/system/$unit`) and the two known files under its dedicated directory (`id_ed25519`, `known_hosts`); run `sudo systemctl daemon-reload`, and remove the dedicated directory with `rmdir` only if empty. Do not use broad wildcard deletions. Recheck `systemctl status "$unit"` and the known port after cleanup. Leave the service and files intact if other consumers or uncertain ownership are discovered.

On the **intermediary Relay host**, inspect the existing Unix account's `authorized_keys` and remove **only the exact generated public client key** for this Relay after verifying no other active session uses it. Back up that file within its existing access controls; retain every unrelated entry and maintain its mode/owner. Do not remove the SSHD, Unix account, firewall state, or unrelated keys. Deleting the Gateway database registration by itself does **not** perform any of these host operations.

**Database migration rollback is deliberately guarded.** The onboarding-identity migration's `down()` refuses to drop columns while a record retains encrypted Relay login material. This prevents silently losing a key needed by a running service. A standard `migrate:rollback` is safe for empty/legacy records with no generated identity; it intentionally fails for populated identities. For a downgrade involving generated keys, first arrange explicit host-side service/authorization reconciliation and a separately approved data/key migration plan, preserve a tested backup, and only clear retired identity data when it is truly no longer in use. Do not bypass the guard, delete records en masse, or rotate APP_KEY as a workaround.

## Security and acceptance boundary

A pinned **Relay SSHD host key** authenticates the intermediary. The real SSH Target key or HTTPS TLS and connector authorization remain independently validated after the SOCKS5 hop. Binding to 127.0.0.1 does not isolate other local Unix users on a shared host; use existing OS isolation if the environment requires it. Preserve encrypted keys and APP_KEY together for recovery. Never submit the native SSH Relay login key through the web form, terminal chat, or logs.

**Installed-host acceptance still required:** physical separate-host two-command installation, terminal closure and real reboot recovery; authenticated registered SSH/SFTP/retained Jobs; WordPress OAuth consent/token/MCP; real no-Direct-fallback interruption/recovery and offline Owner UI deletion. Disposable GitHub CI already exercised native systemd and OpenSSH, but its fixtures do not prove the real installed NL/IR environment. A source test or Release alone never proves Production deployment.


Target-bound HTTP and SSH resolve the current route and binding revision from one database snapshot. A retained WordPress MCP session rechecks that binding before each new request, including session cleanup; a retired route receives no further requests from that session. A request already dispatched remotely cannot be recalled.
