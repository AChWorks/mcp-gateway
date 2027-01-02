# MCP Gateway v3.13.1

**Stable v3.13.1 — OpenAPI downloads and Admin refinements**

- Allow 60 seconds per OpenAPI download by default. Change the timeout in Add or Edit Target for Generic REST and ArvanCloud. Ordinary API and OAuth timeouts stay unchanged.
- Retry interrupted OpenAPI downloads through the same Relay within the original timeout. Ordinary API operations are never replayed by this recovery path.
- Report download failures with the observed network stage or HTTP status. A partial response no longer appears as an unsent request.
- Clarify the preset names in Add Target and Edit Target. The guidance text stays unchanged.
- Align the count badges with the Targets and Connection Relays headings.

Back up the application, configuration, keys, storage and database together before updating. Migration 000028 adds optional Target timeouts. Restore the matching backup for rollback. No Relay reinstall is required from v3.13.0.

# MCP Gateway v3.13.0

**Stable v3.13.0 — Web Target transport options and inventory preferences**

- Register HTTP or HTTPS destinations for Generic REST, OpenAPI, ArvanCloud, public Generic MCP and WordPress. HTTPS verifies certificates by default. For self-signed endpoints, clear **Verify TLS certificate** for that destination. Same-origin OpenAPI follows the API choice.
- HTTP transmits credentials in clear text. Unverified HTTPS cannot authenticate the server. Provider and browser requirements still apply. Existing Targets keep verification enabled.
- Choose 10, 25, 50 or 100 rows in Targets and Connection Relays. The default is 25. This browser remembers each list separately for your account.
- Pause and Resume now use SVG icons. Manage opens Relay details without an extra arrow.
- Add and Edit Target offer four editable AI guidance examples. Replacing existing text requires confirmation. Save the form to apply. Permissions are unchanged.

Back up the application, configuration, keys, storage and database together before updating. Migration 000027 adds transport preferences. Rollback requires the matching backup. No Relay reinstall is required from v3.12.1.

# MCP Gateway v3.12.1

**Stable v3.12.1 — Target routes and compact Relay management**

- **Targets** shows the registered endpoint, selected route, recorded checks and operation status separately. Filter by route or check result. Open **Inspect** for the ordered Relay path or the Reverse SSH setup and Gateway listener. This fixes an incorrect Direct label on relayed SSH Targets.
- In **Connection Relays**, search by name, protocol or upstream and filter by routing status. Use **Test** on the row or **Manage** for assigned Targets, setup and password-confirmed changes.
- These screens use saved configuration and check evidence. A successful check is not a live heartbeat. Routing, credentials and fallback behavior are unchanged.

### Installation and update

Use the deployment ZIP for a new installation or the update ZIP for a supported v3 installation. Back up the application, configuration, storage, keys and database together before updating. This patch adds no migration and requires no Relay service reinstall from v3.12.0. Restore the matching backup if a rollback is needed. See the [Relay guide](https://github.com/AChWorks/mcp-gateway/blob/v3.12.1/docs/CONNECTION-RELAYS.md).

# MCP Gateway v3.12.0

**Stable v3.12.0 — Import, edit and chain Connection Relays**

- Open **Connectivity → Connection Relays → Add Relay**. Paste a VLESS, VMess, Trojan, Shadowsocks, Hysteria2, WireGuard, SOCKS5 or HTTP profile, or Xray JSON with one supported proxy outbound. Leave **Auto-detect** selected or choose the format. Existing SSH Relays keep their own setup.
- For a multi-hop route, choose **Via Relay** when adding or editing an SSH Relay. The first hop can use SSH or an imported profile. Assign the last Relay to your Target. After changing an SSH path, rerun its Gateway command. A dependent SSH service uses the worker account and Linux `setpriv`. Chaining through managed SSH also needs cgroup v2 and `ss --cgroup` to verify socket ownership. Existing direct SSH Relays keep their current routing.
- An Owner can reopen the complete encrypted configuration using **View and edit configuration** and password confirmation. Treat this page as sensitive. Changes are tested before replacing an active route. An unsuccessful test of a valid new route leaves it disabled.
- A stalled TLS probe gets another chance within the original 15 seconds. The probe sends no application request. If a Relay fails, the Gateway keeps the selected route and never falls back to Direct. Check the real Target separately. Use separate WireGuard peer identities for independent routes.

### Installation and update

Back up the application, configuration, storage, keys and database together. Use the deployment ZIP for a new installation or the browser updater from v3.11.0. Migration `000026` extends the Relay records and preserves existing SSH settings.

To import configurations, run `sudo bash resources/relay/install.sh` once from the verified installation on the Gateway host. This optional Linux systemd service runs as the PHP worker. Confirm that the HTTPS origin in `APP_URL` or `GATEWAY_RELAY_PROBE_URL` is reachable through the intended Relay. See the [setup and recovery guide](https://github.com/AChWorks/mcp-gateway/blob/v3.12.0/docs/CONNECTION-RELAYS.md#import-a-configuration). For rollback, stop the new service if installed and restore the full matching pre-upgrade snapshot.

# MCP Gateway v3.11.0

**Stable v3.11.0 — Default hosted Claude sign-in and configurable public CIMD clients**

- Gateway now recognizes the public client identifier that hosted Claude sends by default. This fixes the `invalid_client` response at authorization for that flow. Sign in to Gateway in the same browser, connect to your HTTPS `/mcp` URL using **Claude’s OAuth client (CIMD)** and verify **Claude (CIMD)** before approving. You do not need a client secret or an open DCR endpoint.
- Existing ChatGPT and DCR connections keep their own credentials and grants. The new profile requires separate user consent. If you previously disabled CIMD discovery, review `OAUTH_CHATGPT_CIMD_ADVERTISE` before adding a new connector.
- Register other approved public clients using `OAUTH_CIMD_PROVIDERS` and the [profile setup guide](https://github.com/AChWorks/mcp-gateway/blob/v3.11.0/docs/OAUTH-CLIENT-REGISTRATION.md#public-cimd-for-hosted-claude-and-other-services). Gateway checks the exact HTTPS callback against local configuration and the client’s document. Claude Enterprise managed authentication with ES256 is a separate flow outside this public profile.

### Installation and update

Use the deployment ZIP for a fresh installation or the browser updater from v3.10.0. Back up the database, application, storage, keys and configuration together. Migration `000025` adds the enabled `cimd_claude` profile without creating a user grant. To roll back, restore the complete matching pre-upgrade snapshot.

# MCP Gateway v3.10.0

**Stable v3.10.0 — Hosted Claude and configurable OAuth registration**

- Sign in to Gateway in the same browser before connecting. In Claude, add your HTTPS `/mcp` URL, select **OAuth → Automatic registration (DCR)** and check **Claude (DCR)** on the consent screen. The hosted client uses S256 PKCE without a client secret.
- **If dynamic registration is already enabled, upgrading also permits hosted Claude registration.** New installations keep registration off by default. Existing ChatGPT connections retain their credentials and permissions. Every new registration needs separate sign-in and consent before it can access MCP.
- Add other services with approved HTTPS callbacks through `OAUTH_DCR_PROVIDERS`. See the [provider configuration guide](https://github.com/AChWorks/mcp-gateway/blob/v3.10.0/docs/OAUTH-CLIENT-REGISTRATION.md#hosted-claude-and-other-services) for public and confidential clients. Closing registration preserves existing grants.
- Gateway reports a retryable error if it cannot load the verification key during access-token revocation. Treat the grant as active until revocation succeeds.

### Installation and update

Use the deployment ZIP for fresh installations or the browser updater from v3.9.0. Back up the database, application, storage, keys and configuration together. This release adds no database migration. For rollback, restore the matching pre-upgrade snapshot because older versions cannot interpret new public DCR profiles.

# MCP Gateway v3.9.0

**Stable v3.9.0 — WordPress connection recovery**

- Gateway can recover a WordPress token renewal after repeated response loss. With WP AI Bridge v0.8.1 and the minute scheduler running, recovery uses the same admitted operation for up to 15 minutes. It never repeats a business action.
- Inspect Bridge information keeps handled failures and the diagnostic reference inside Admin. A successful metadata check alone does not establish authorization.
- Optional `BRIDGE_REFRESH_TIMEOUT_SECONDS` controls new renewal requests. The default inherits the ordinary request timeout. Enable `BRIDGE_TIMING_ENABLED` for available transport timings.

### Installation and update

Update WP AI Bridge first. Use the deployment ZIP for fresh installations or the browser updater from v3.8.0. Back up the database, application, keys and configuration together. The database migration leaves existing unresolved renewals outside delayed recovery. Follow the Owner reconciliation procedure for those connections after remote revocation. Resolve pending renewals before rollback.

# MCP Gateway v3.8.0

**Stable v3.8.0 — Short personal MCP tokens**

- **Personal tokens issued before this update stop working.** Create replacements in **Connection information → Personal MCP tokens** and update those clients. Existing OAuth connections are unaffected.
- The new 47-character token appears once beside a Copy button. The page shows the client name, reference and expiry. If the browser blocks copying, copy the selected value manually. Only a digest of the secret is stored.
- The release process now qualifies direct upgrades from the immediately preceding Stable only. Previously published releases retain their own upgrade paths.

### Installation and update

Use the deployment ZIP for a fresh installation or update directly from v3.7.1. For older installations, apply compatible intermediate updates first. Back up the database, application, keys and configuration together. The migration retires previous personal credentials. No new server settings are required.

# MCP Gateway v3.7.1

**Stable v3.7.1 — Choose a lifetime for personal MCP tokens**

- In **Connection information → Personal MCP tokens**, choose a duration instead of entering a UTC date. Months and years use calendar boundaries.
- **Never** removes automatic expiry. Revoke the token when you stop using the client. Account permissions, AI access and grant revocation still apply. See the [client setup guide](https://github.com/AChWorks/mcp-gateway/blob/v3.7.1/docs/STANDARD-MCP-CLIENTS.md).

### Installation and update

Use the deployment ZIP for a fresh installation or the Owner updater from v3.6.0, v3.6.1 or v3.7.0. Keep a verified backup of the database, application, configuration and keys before updating. The migration allows a missing expiry for personal tokens. Standard OAuth tokens still require an expiry. No new server settings are required.

# MCP Gateway v3.7.0

**Stable v3.7.0 — Connect standard remote MCP clients**

- Updated locked dependencies to address security advisories in HTTP handling, SSH, Markdown, date processing and environment parsing. No additional packages or operator configuration are required.
- The SSH transport supports the updated library’s nonblocking identification reads while preserving the original transfer deadline for SFTP and staged commands.
- Register public or confidential OAuth clients on the existing `/mcp` endpoint. The Gateway supports PKCE S256, exact callbacks and the `none`, `client_secret_basic` and `client_secret_post` methods. Existing ChatGPT connections keep their registration and grants.
- For trusted clients that accept a Bearer token, open **Connection information → Personal MCP tokens**. Choose a name and UTC expiry, confirm your password and copy the token once. Use its reference to revoke it independently. Each token follows your current AI and Target permissions, including any write access.
- See [client setup and compatibility](https://github.com/AChWorks/mcp-gateway/blob/v3.7.0/docs/STANDARD-MCP-CLIENTS.md). Tests covered the protocols with simulated clients. Individual commercial applications still require live verification.

### Installation and update

Use the deployment ZIP for a fresh database or the permanent Owner updater from v3.5.2, v3.6.0 or v3.6.1. Keep a verified backup of the database, application, keys and configuration together. The migration adds a personal token profile and a nullable label. Existing tokens remain unchanged. No new environment setting is required for existing clients.

# MCP Gateway v3.6.1

**Stable v3.6.1 — Refined Owner software updater presentation.**

- **Updater:** separate version comparison, update status, and release notes into a responsive Gateway-styled panel. Show the actual operation phase, available actions, warnings, and recovery state without inventing completion percentages or changing update behavior. Temporary/manual pages and recovery views use the same self-contained presentation, including when the installed stylesheet is unavailable.
- **Compatibility:** preserve existing Owner authentication, CSRF, official release and checksum selection, worker execution, update/recovery engine, persistent data, and Nginx route contract. No new dependencies, database migrations, configuration requirements or admission policy.

### Installation and update

Use the existing permanent Owner updater for a compatible official Stable once published. The rolling direct-update window is v3.5.1, v3.5.2 and v3.6.0, subject to exact release-package qualification. Publication does not install the release; actual installed online update acceptance remains tracked in [#330](https://github.com/AChWorks/mcp-gateway/issues/330).

# MCP Gateway v3.6.0

**Stable v3.6.0 — Preserve data fidelity, native operation evidence and connector capacity.**

- **Generic REST and ArvanCloud:** preserve admitted operation query parameters and HEAD semantics, remove redundant fixed query/path/search ceilings, and expose applicable operation capacity and descriptive-document completeness. Existing destination, access, ingress, timeout and resource controls remain. An optional deployment-specific `GATEWAY_API_QUERY_MAX_BYTES` setting is available; it adds no query ceiling when unset.
- **MCP and JSON fidelity:** preserve exact numeric tokens and safe original JSON evidence when native decoding or projection would lose information; distinguish numeric/duplicate-member loss, partial results, matched RPC errors, decoder failures and provider outcomes. Credential withholding and existing authorization remain intact; ambiguous or unsupported representations retain their documented fallback behavior.
- **OpenAPI:** preserve map/list identity, typed numeric evidence, and separate root/reference completeness through REST and ArvanCloud discovery. Explicitly report unverified YAML scalar fidelity where the native parser cannot establish exact scalar spelling. No new parser or claim of universally lossless YAML reconstruction.
- **SSH operator diagnostics:** align native systemd unit identity validation with the 255-byte boundary and supported escaped spelling. Report journal capture, observed/retained bytes, omitted native fields, partial results and best-effort cursor continuity truthfully.
- **Efficiency:** avoid projecting unselected Generic MCP catalog entries; exact detail retains required original-entry and whole-page alignment evidence. Representative isolated lossy selective/detail workloads reduced incremental peak allocation by approximately 19% with matching output fingerprints. This does not establish a universal latency, provider, client or production-capacity improvement.
- **Permanent Owner updater:** the HTTPS `/update/` page stays available after temporary staging cleanup. Check the official compatible Stable and release notes, then explicitly start the update using the existing enabled Owner session. The server verifies the official ZIP and checksum, executes the existing Stage/Finish engine independently of the browser, and retains truthful status and recovery evidence. First adoption and manual fallback still use the Update ZIP. Online execution uses existing PHP/CLI, ZIP, process and verified site HTTPS capabilities; no separate service, Cron, database or account.
- **Qualification:** the independently reviewed and integrated [Gateway source audit #423](https://github.com/AChWorks/mcp-gateway/issues/423) and its owning PRs provide the exact regression, installed fixture and CI evidence. No new dependency, database migration, required configuration or connector re-enrollment relative to v3.5.2. Actual external capacity, installed acceptance and operational field verification remain separately tracked in [#154](https://github.com/AChWorks/mcp-gateway/issues/154), [#330](https://github.com/AChWorks/mcp-gateway/issues/330) and [#328](https://github.com/AChWorks/mcp-gateway/issues/328).

### Installation and update

Use the official checksummed deployment ZIP or separate browser Update ZIP once published. After first adoption, the permanent Owner updater supports subsequent qualified official releases without manual ZIP transfer. The rolling direct-update window is v3.5.0, v3.5.1 and v3.5.2, subject to exact release-package qualification. Retain independently restorable database, code, configuration and signing-key backups. Publication and upload do not install the update.

# MCP Gateway v3.5.2

**Stable v3.5.2 — Preserve registered endpoint and OpenAPI routing compatibility.**

- **WordPress:** support advertised REST and OAuth endpoints with fixed routing queries, including WordPress Plain Permalinks (`?rest_route=`). Preserve exact issuer/resource identity, same-origin validation and token assertions through pairing, refresh and revocation. The tested WordPress 6.9 / WP AI Bridge 0.7.4 / MCP Adapter 0.7.2 lifecycle supports both Pretty and Plain Permalinks without changing the site's permalink settings.
- **Generic MCP:** preserve the registered routing query on public HTTPS and private SSH HTTP endpoints, including TCP and Unix sockets. Personal OAuth retains the exact resource identity during authorization, refresh and revocation.
- **Generic REST and ArvanCloud:** allow fixed routing queries on registered OpenAPI document URLs and configured read-only GET verification URIs, including service/personal OAuth where supported. Preserve independent operation-query and credential handling; reject conflicting authentication parameters before dispatch. Existing origin, route, TLS, authorization and destination checks remain in force.
- **Qualification:** independently approved [#420](https://github.com/AChWorks/mcp-gateway/pull/420) and [#421](https://github.com/AChWorks/mcp-gateway/pull/421); real installed mixed lifecycle, private OpenSSH HTTP, browser and database acceptance passed in source CI. No new dependency, database migration, required configuration or connector re-enrollment relative to v3.5.1. No change to ordinary API base/path and caller-query contracts.

### Installation and update

Use the official checksummed deployment ZIP or separate browser Update ZIP. The rolling direct-update window is v3.4.4, v3.5.0 and v3.5.1, subject to exact release-package qualification. Retain independently restorable database, code, configuration and signing-key backups. Publication and upload do not install the update. [Installed acceptance #330](https://github.com/AChWorks/mcp-gateway/issues/330) remains separate.

# MCP Gateway v3.5.1

**Stable v3.5.1 — Retire obsolete AChrix integration code and correct browser-updater runtime cache continuity.**

- **Runtime cleanup:** remove the unused Go-era AChrix-specific fault projection and its unused helper. Existing registered connectors, shared MCP transport, authorization, credential redaction, uncertain-outcome handling and no-replay semantics remain intact.
- **Browser updater:** invalidate the opcode cache for Gateway-managed files during replacement and restoration when the PHP cache API is active. Verify the runtime actually loaded by HTTP Finish and health checks, not only the files on disk. No shared-host cache reset or new dependency.
- **Future interoperability:** the redesigned AChrix CMS integration remains deferred until its supported contract is ready; evaluate the existing Generic MCP and Generic REST connectors before introducing any dedicated adapter. No retired integration or compatibility shim is retained.
- **Qualification:** preserve the independently approved runtime retirement in [PR #413](https://github.com/AChWorks/mcp-gateway/pull/413), including its generic regression coverage and isolated CI fixture corrections. No new dependency, schema migration, configuration requirement, permission, UI change or product usage restriction relative to v3.5.0. The credential-editing and audited dependencies in v3.5.0 are included unchanged.

### Installation and update

Use the official checksummed deployment ZIP or separate browser Update ZIP once published. The rolling direct-update window is v3.4.3, v3.4.4 and v3.5.0, subject to exact release-package qualification. A direct update from v3.4.4 does not require installing v3.5.0 first. The browser updater replaces the managed application tree, including removal of obsolete runtime files; retain independently restorable database, code, configuration and signing-key backups. Publication does not update a running Gateway.

[Reviewed retirement #413](https://github.com/AChWorks/mcp-gateway/pull/413) · [Future CMS integration #86](https://github.com/AChWorks/mcp-gateway/issues/86) · [Installed acceptance #330](https://github.com/AChWorks/mcp-gateway/issues/330).

# MCP Gateway v3.5.0

**Stable v3.5.0 — Consistent saved credential editing and recovery.**

- **Credential edits:** retain unchanged saved credentials; independently retain, replace, add or explicitly remove applicable REST bindings. Omitted inputs do not erase existing values. Compatible changes use explicit Owner-approved reuse where required by the connector; identity, destination, trust and verification remain separately enforced.
- **OpenAPI authentication:** explicitly use the current compatible API credential owner for authorized document discovery without copying its token; preserve independent document credentials, unauthenticated URLs and uploaded documents. Rotation follows the credential owner.
- **Connector continuity:** consistent SSH, Generic REST, Generic MCP and ArvanCloud configuration updates, including compatible endpoint changes, SSH passphrase correction and existing OAuth registration/reapproval semantics. Configuration drafts are bound to the loaded revision; stale edits cannot silently overwrite a newer configuration.
- **Storage and recovery:** preserve existing connector-owned vaults, Target identity and access assignments. No new database schema, duplicate secret store or obsolete-format reader. Genuinely incompatible credentials can be explicitly reconfigured through existing recovery actions when needed; do not reset valid credentials indiscriminately.

- **Dependency security:** refresh the affected Laravel, HTTP client, JWT, Markdown, date/time and SSH library versions within their supported major families. No new direct dependency; Carbon now requires the transitive Symfony time polyfill. Preserve the existing PHP compatibility contract and verify the locked runtime with Composer's live security audit before publication.

### Installation and update

Use the official checksummed deployment ZIP or separate browser Update ZIP once published. The rolling direct-update window is v3.4.2, v3.4.3 and v3.4.4, subject to exact release-package qualification. This package introduces no new schema migration. Retain independently restorable database, code, configuration and signing-key backups. Publication does not update a running Gateway.

[Credential editing contract #414](https://github.com/AChWorks/mcp-gateway/issues/414) · [Implementation #415](https://github.com/AChWorks/mcp-gateway/pull/415) · [Installed acceptance #330](https://github.com/AChWorks/mcp-gateway/issues/330).

# MCP Gateway v3.4.4

**Stable v3.4.4 — Reliable optional native SSH readiness under restricted PHP runtimes.**

- **Target availability:** Create, Detail and Edit no longer fail with an unhandled filesystem warning when PHP's `open_basedir` prevents inspection of an optional OpenSSH or PHP helper executable. Existing non-native connectors remain independent of native private MCP readiness.
- **Native transport diagnostics:** identify unavailable native process lifecycle and socket functions by name before dispatch, preserving the existing `native_ssh_unavailable`, not-executed and no-send contracts. Optional FIFO logging remains optional; authorization, routes, host-key verification, credential handling and actual transport behavior are unchanged.
- **Installation and OAuth:** optional native preflight is informational in `gateway:check`, not a required installation dependency. Preserve required signing-key validation and the controlled JWKS unavailable response under restricted file access. Avoid Symfony's terminal-size subprocess when its existing process-close dependency is missing, using its standard defaults only for unset terminal dimensions.
- **Compatibility and qualification:** no new dependency, schema migration, configuration key, permission, artificial limit, transport fallback or Admin redesign. The runtime correction was independently approved, with actual restricted PHP and PHP-FPM regression evidence and real OpenSSH, browser, database and packaged upgrade tests. Official package publication and installed-host acceptance remain separately verified.

### Installation and update

Use the official checksummed deployment or separate browser Update ZIP. The rolling direct-update window is v3.4.1, v3.4.2 and v3.4.3, subject to exact release-package qualification. No new migration from v3.4.3; earlier supported releases still apply their existing pending migrations. Preserve independently restorable database, code, configuration and signing-key backups. For site-specific PHP settings, see [optional native OpenSSH runtime readiness](docs/DEPLOYMENT.md#optional-native-openssh-runtime-readiness). Publication does not update a running Gateway.

[Runtime regression #409](https://github.com/AChWorks/mcp-gateway/issues/409) · [Reviewed implementation #410](https://github.com/AChWorks/mcp-gateway/pull/410) · [Installed acceptance #330](https://github.com/AChWorks/mcp-gateway/issues/330).

# MCP Gateway v3.4.3

**Stable v3.4.3 — Concurrent operations, accurate admission accounting and reliable recovery.**

- **SSH and Batch concurrency:** independent authorized commands, reads, exclusive creates and separate Batch parents can progress on the same Target without an unrelated whole-operation lease. Replacement SFTP transfers stage and verify independently; coordinate only final destination publication and settlement. Keep actual authority, peer identity, content verification, original deadlines, selected capacity, rolling order and unknown-effect fences. Recovered Batch capacity becomes available in fair parent order.
- **Logical operation accounting:** charge each existing Command/SFTP lane once per logical Patch, Script or Job operation, not for every internal session. Paired reservations preserve shared counters and fail-closed persistence; separate Admin resource buckets no longer consume each other's allowance. Adaptive FileStore reservation pacing reduces avoidable contention without changing the rate window, lock lease, acquisition budget or other cache drivers.
- **Deadline and configuration ownership:** preserve original aggregate deadlines through signed-file ingress, inline/streamed SFTP and prepared HTTP dispatch. Independent configurable standalone SSH setup and API/REST time profiles preserve absent-key legacy behavior on existing installations; no new required setting. Validate actual timestamp/cache representation rather than substituting shorter reservations. Ordinary SSH execution time remains separate from setup.
- **Recovery:** coalesce matching committed service tokens and WordPress refresh successors under current authority; prioritize an exact fresh ambiguous WordPress maintenance refresh before unrelated blocking work, within the existing recovery contract. Persist positive SSH Job stop acknowledgement and require independent current original-unit evidence before settling cancellation. Preserve managed Reverse listener quarantine across Target removal. No automatic replay of an uncertain external effect.
- **Measured improvement:** matched local FileStore admission fixtures accepted 24/24 same-Target operations across three eight-worker rounds, compared with 3/24 on v3.4.2. The adaptive pacing experiment reduced successful-admission p95 by about 74–91% across one/two lanes and eight/31 workers, with unchanged accepted counts and mean CPU cost per call approximately -1.3% to +3.7%. These are isolated synthetic admission measurements, not remote SSH throughput, production latency, guaranteed FIFO fairness or arbitrary host capacity.
- **Compatibility and qualification:** 37 standard MCP Tools, existing public permissions, operational rate/size/time settings and dependency versions are retained. One additive nullable migration, `0001_01_01_000020_record_ssh_job_stop_receipt.php`, records positive stop receipts; historical Jobs are not backfilled with invented evidence. Existing v3.4.0–v3.4.2 installations have this one new migration (assuming their prior migration ledgers are complete). All fifteen implementation packages #393–#407 independently approved; exact affected validation includes real MariaDB, Chromium, native SSH/systemd/Reverse and installed-mixed profiles. Consolidated release package qualification remains mandatory; installed-host and sustained capacity acceptance remain separate.

### Installation and update

Use only official checksummed deployment or separate browser Update ZIPs. The rolling direct-update window is v3.4.0, v3.4.1 and v3.4.2, subject to exact release-package qualification. Preserve independently verified restorable database, code, configuration and signing-key backups before upgrading; code rollback does not reverse committed DDL. Publication does not modify any running Gateway.

[Gateway-wide audit and evidence #392](https://github.com/AChWorks/mcp-gateway/issues/392) · [Final pacing correction #407](https://github.com/AChWorks/mcp-gateway/pull/407) · [Configuration](docs/CONFIGURATION.md) · [Deployment and recovery](docs/DEPLOYMENT.md) · [Installed and field acceptance #330](https://github.com/AChWorks/mcp-gateway/issues/330) · [Capacity #154](https://github.com/AChWorks/mcp-gateway/issues/154).

# MCP Gateway v3.4.2

**Stable v3.4.2 — Efficient MCP request construction and lossless connector result processing.**

- **MCP result presentation:** compact JSON text mirrors for ordinary Gateway operation envelopes retain complete structured content, exact embedded provider text/raw values, typed JSON, diagnostic evidence and existing SDK validation. Native/explicit result shapes retain SDK handling. No silent truncation, automatic summary, reference store or removal of a provider's independent representations.
- **Request construction:** defer unrelated execution-service resolution until the selected SDK-validated tool callback. Tool definitions, current settings, actor/client identity, permission checks and final dispatch fences remain intact. No authorization cache or new dependency.
- **REST and ArvanCloud:** avoid redundant credential-echo decoding, minimize overlapping nonempty match keys only for existence detection, and reuse an exact successful JSON encoding for an unchanged secret-free value. Preserve existing credential inventories, fail-closed checks, numeric precision/fallback, data and diagnostic semantics. REST document inspection benefits without changing origin or authentication policy.
- **WordPress and Generic MCP:** avoid redundant successful WordPress data conversion while preserving failure diagnostics and loss-aware catalogs; explicitly reuse a fresh invocation-owned Generic MCP result only when its connection has no known secrets. All secret-bearing and default independent-copy paths retain established redaction. Complete provider results, authorization and no-replay semantics remain intact.
- **Measured efficiency:** matched isolated fixtures showed 59.1% lower median REST Bearer projection time for 5,000 rows, roughly 50% lower extra PHP allocation for 1,000-row WordPress data projection, and elimination of redundant cloning in a dense secret-free Generic MCP result. Earlier isolated SDK/registrar measurements show reduced dense JSON serialization size and registration overhead. These are phase-specific comparisons, not production latency, physical RSS or actual model-token/billing savings. Some small/opaque shapes gain little. See the linked measurement record for workloads and limitations.
- **Compatibility and qualification:** 37 standard MCP tools and 19 migration identities remain unchanged from v3.4.1; no new migration, UI change, dependency, configuration requirement, permission or usage restriction. Both implementation packages were independently approved; exact affected CI includes real MariaDB, Chromium, SSH/systemd/Reverse and both installed WordPress Adapter profiles. Actual receiving-client behavior on the newly installed release, sustained external capacity and operator-host acceptance remain separate.

### Installation and update

Use only official checksummed deployment or separate browser Update ZIPs. The rolling direct-update window is v3.3.0, v3.4.0 and v3.4.1, subject to exact package qualification. Existing v3.4.0/v3.4.1 installations need no new migration; v3.3.0 still needs its existing pending migrations. Verify a restorable database, code, configuration and secret/key recovery set before updating. Publication does not install or update any running Gateway.

[Efficiency package #386](https://github.com/AChWorks/mcp-gateway/issues/386) · [Implementation #387](https://github.com/AChWorks/mcp-gateway/pull/387) · [Pre-release follow-up #388](https://github.com/AChWorks/mcp-gateway/pull/388) · [Measurements #154](https://github.com/AChWorks/mcp-gateway/issues/154) · [Deployment and recovery](docs/DEPLOYMENT.md) · [Installed and field acceptance #330](https://github.com/AChWorks/mcp-gateway/issues/330).

# MCP Gateway v3.4.1

**Stable v3.4.1 - Consistent Admin design and safer Operational settings recovery.**

- **Unified Admin forms:** consistent native controls, spacing, responsive grids and conditional fields across the existing Target connector forms, Discovery profiles, OAuth configuration and Operational settings. Keep existing routes, accessible labels, keyboard feedback, light/dark presentation and native no-JavaScript workflows.
- **Operational settings:** show read-only Host readiness separately from the operational form, organize settings into focused sections with one deliberate confirmation and one atomic version-checked save. All supported settings remain available in the native form. Unsaved-change and validation guidance use the existing authorization, password and CSRF boundaries.
- **Correct stale-draft recovery:** a rejected stale settings submission shows the currently persisted revision and values, rather than silently rebasing rejected older input onto a newer revision. One coherent, focused notice explains that the earlier draft was not applied; genuine validation errors remain visible. Same-revision non-secret drafts are preserved. Review and re-enter intended changes, then confirm and save. No additional operational restriction.
- **Compatibility:** the 37 standard MCP Tools, API contracts, authorization policy, configuration requirements, dependencies and database schema are unchanged from v3.4.0. No new migration for v3.4.0 installations; older supported installations still apply their existing pending migrations.
- **Qualification:** independently approved Admin package [#384](https://github.com/AChWorks/mcp-gateway/pull/384), actual Chromium enhanced/native interaction checks and isolated installed populated upgrade/restore evidence. The v3.4.0 native ChatGPT catalog has been verified with all 37 tools, including representative SSH/WordPress discovery and read-only operations. Positive native Generic MCP/REST provider execution, actual long-idle continuity, operator-host recovery and deployment-specific capacity remain separate acceptance work; do not treat those as certified by this release.

### Installation and update

Use only the official checksummed deployment or separate browser Update ZIP. The rolling direct-update window is v3.2.0, v3.3.0 and v3.4.0, subject to exact published package qualification. Verify a restorable database, code, configuration and secret/key recovery set before updating. Publication does not modify any installed Gateway.

[Admin UI quality standard](docs/ADMIN-UI-QUALITY.md) · [Deployment and recovery](docs/DEPLOYMENT.md) · [Admin acceptance #383](https://github.com/AChWorks/mcp-gateway/issues/383) · [Installed and field acceptance #330](https://github.com/AChWorks/mcp-gateway/issues/330) · [Capacity #154](https://github.com/AChWorks/mcp-gateway/issues/154).

# MCP Gateway v3.4.0

**Stable v3.4.0 — Generic MCP and REST integration, progressive discovery, adaptable capacity and consolidated qualification.**

- **Generic MCP:** register a compatible independent HTTPS service or a private service through existing verified SSH routes. Discover its live catalog, inspect exact tool schemas and invoke through three standard tools. Explicit authentication, personal delegated OAuth, current actor/Target permissions, peer identity and route fencing preserve the existing authority model; no mandatory broker, per-provider Gateway plugin or new daemon.
- **Generic REST / OpenAPI:** registered fixed API endpoints with optional OpenAPI catalog, explicit static, personal or service OAuth credentials, shared wire validation and exact effect-time authority. Direct and Relay routes retain their trust and diagnostic boundaries. Grant-specific configuration help reflects the provider contract; no arbitrary URL proxy.
- **Progressive discovery and profiles:** deterministic search, exact detail and optional saved presentation views over authorized capabilities. No automatic permission grants, hidden execution gate or mandatory profile. The standard source inventory grows from 31 to 37 tools; discover the actual installed inventory through the authenticated client.
- **Adaptable operations:** separately configurable deployment-wide buffered HTTP budget (default 8 MiB), SSH Job per-stream capture (default 1 MiB, persisted per admitted Job), existing independent command/SFTP operation-rate settings (30 per minute each by default), and existing whole-file admission budgets. Remove redundant history, selection, native path, file and specialized WordPress paging/publishing ceilings while preserving exact protocol/representation, physical resource, integrity and authorization boundaries. Add negotiated framed binary metadata alongside the compatible legacy file wire. Explicit large Access reviews retain atomic whole-selection application, stale-state checks and required Activity; no automatic selection of unreviewed targets.
- **Efficiency and reliability:** reduced Batch payload hydration, deferred encrypted argument retrieval, filtered discovery, current SSH binding reads, selected Access paging, route-epoch audit writes, aggregate file reservations and OpenAPI normalization. Preserve fresh authorization and original effect/recovery semantics. Representative isolated experiments include committed 10,000-target group and direct-access applications and real above-default decoded HTTPS responses; these are not guarantees of arbitrary production payloads or concurrency.
- **Security and installation:** Laravel is upgraded from 13.42.0 in v3.3.0 to 13.44.1, addressing both [CVE-2026-142611 (Medium)](https://github.com/advisories/GHSA-cq3g-fj94-c8p3) and [CVE-2026-142610 (High)](https://github.com/advisories/GHSA-c25c-x5r7-2v5m). Preserve literal database connection values during initial installation, serialize one application-root installer, and report safe public failures.
- **Database and access migration:** v3.4.0 adds nine migration identities (000011 through 000019) relative to v3.3.0: Generic MCP and private-service configuration, new-capability permission initialization, generalized downstream OAuth storage with separate Target-owned and personal grants and widened expiry representation, discovery profiles, Generic REST configuration and persisted SSH Job capture budgets. Existing non-Owner accounts do not automatically gain the new Generic MCP inspection/execution capabilities. Preserve existing WordPress OAuth records and historical Job capture budgets; existing credentials, grants, journals and required audit remain authoritative. Interrupted DDL recovery is qualified in the isolated upgrade tests; independently verified backup and recovery prerequisites still apply.
- **Admin:** approved native Access review/pagination, separate operational budgets, truthful compact SSH Job capture help and REST grant-specific guidance within the existing responsive Admin. Real Chromium and representative installed provider/SSH, MariaDB and package recovery tests support the integrated implementation. Native ChatGPT, operator-host, sustained-load and deployment-specific acceptance remain distinct.

### Installation and update

Install only official checksummed deployment assets. For existing installations, use the separate browser Update ZIP, never overwrite with the fresh-install ZIP. The rolling direct-update window is v3.1.1, v3.2.0 and v3.3.0; the exact v3.4.0 package must pass all three released-baseline upgrade and backup-integrity gates before publication. Before a host update, independently verify restorable database, code, configuration and secret/key backups. Do not assume code rollback reverses committed database DDL. Publication does not deploy or migrate any running Gateway.

[Deployment and recovery](docs/DEPLOYMENT.md) · [Configuration](docs/CONFIGURATION.md) · [Generic MCP](docs/GENERIC-MCP-CONNECTOR.md) · [Generic REST](docs/GENERIC-REST-CONNECTOR.md) · [Integrated program #371](https://github.com/AChWorks/mcp-gateway/issues/371) · [Final qualification #381](https://github.com/AChWorks/mcp-gateway/pull/381) · [Capacity evidence #154](https://github.com/AChWorks/mcp-gateway/issues/154) · [Installed/field acceptance #330](https://github.com/AChWorks/mcp-gateway/issues/330).

# MCP Gateway v3.3.0

**Stable v3.3.0 — Shared downstream MCP transport and efficient WordPress protocol negotiation.**

- **Shared MCP foundation:** a single SDK-backed outbound wire family supports the synchronous Streamable HTTP JSON profiles 2026-07-28 (request-only) and 2025-11-25 (legacy). WordPress uses it directly; future MCP-speaking connectors can reuse it with their own registered identity, credential lifecycle and grants. Native SSH and REST retain their own protocols. No generic arbitrary-URL Target or new public Tool is introduced.
- **Automatic WordPress protocol selection:** prefer the modern request-only profile when supported; negotiate legacy only on explicit compatibility evidence. An advisory observation scoped to the exact Target, route, endpoint and credential avoids repeated warm discovery. Its bounded physical cache lifecycle survives credential/route rotation, concurrent refresh and invalidation; no session, catalog or execution authority is cached. Existing Ability classification and fresh dispatch checks remain in force.
- **Correctness and diagnostics:** preserve JSON object/list identity and SDK schema-mirrored headers, typed local no-send versus uncertain remote effects, and observed downstream RPC/HTTP causes with safe diagnostic references. Remove exact bearer/session echoes without hiding useful evidence. No automatic replay of a possibly dispatched mutation or silent fallback after unrelated errors.
- **Verified interoperability:** real installed WordPress 6.9 and WP AI Bridge 0.7.4 with official Adapter 0.6.1 and 0.7.2 both passed authenticated HTTPS/OAuth/MCP, dynamic Ability, transfer, permission and native SSH acceptance. Warm reads/classified executions required 4/5 downstream calls in the legacy session lane and 1/2 in the modern lane. These are isolated verified request counts, not a production latency or ChatGPT credit guarantee. General SSE streaming, subscriptions and interactive continuation are not implemented by this layer.
- **Compatibility and delivery:** existing 31 standard MCP Tools, Admin UI, authorization, dependency versions, database schema and configuration remain unchanged. No new required service or migration beyond earlier v3 releases. Official fresh-install and separate checksummed browser Update ZIPs target the actual preceding v3.1.0, v3.1.1 and v3.2.0 baselines, subject to exact package qualification. Follow [deployment and recovery](docs/DEPLOYMENT.md); publication does not deploy any host.

Source acceptance, exact independent review and installed fixture evidence: [Issue #366](https://github.com/AChWorks/mcp-gateway/issues/366), [PR #367](https://github.com/AChWorks/mcp-gateway/pull/367). Technical contract: [Shared outbound MCP transport](docs/OUTBOUND-MCP-TRANSPORT.md). Production and actual receiving-client acceptance remain separate under [#330](https://github.com/AChWorks/mcp-gateway/issues/330).

# MCP Gateway v3.2.0

**Stable v3.2.0 — Efficient Batch polling and correlated diagnostic recovery.**

- **Efficient Batch status:** the existing `target-batch-status` Tool accepts `view=summary`, `view=items` or `view=full` (default). Summary and items avoid fetching/decrypting unnecessary retained result bodies; authorization, pagination, diagnostic references and explicit result availability remain intact. A controlled SDK HTTP fixture measured 9,071 B (full), 2,463 B (items), and 1,064 B (summary). These are response-size measurements, not measured AI token/credit savings or production latency guarantees. Existing dual JSON result representations remain unchanged.
- **MCP and OAuth diagnostics:** retain bounded observed protocol method/version, inventory count/hash/pagination, HTTP/JSON-RPC outcomes, safe typed errors and first evidenced resource-authentication rejection stages. Correlated evidence distinguishes server-built inventory from unverified downstream presentation. Existing public protocol and authentication challenges remain compatible. No arbitrary input, token, schema or result-body logging at this boundary.
- **Batch failure and recovery:** Web and MCP share typed admission and unconfirmed-request evidence. Preserve safe provider observations separately from failed settlement, exact child/attempt references where storage permits, and safe same-request recovery guidance. Activity or storage failure does not authorize blind replay or overwrite an authoritative journal outcome. Existing scoped diagnostics and operational fallback preserve relevant safe causes; maintenance responses retain correlation references.
- **Proportionate observations:** bounded, deduplicated hourly evidence for routine discovery, protocol/bearer rejection and rate-limit responses uses the existing cache and Activity retention settings. Explicit omission states do not block requests. Genuine Tool/server failures remain individually correlated; routine entries are pruned before operational evidence under row pressure. Atomic logical hourly rollover avoids stale File Cache expiry races. Shared-cache coordination, cache eviction/reset and retention still constrain evidence availability.
- **Compatibility:** the 31 standard MCP Tools, Admin presentation, authorization, connector transport, dependencies and schema are preserved. No new required service, configuration key or request restriction. WordPress Bridge development and WordPress latency benchmarking remain deferred. The historical ChatGPT 0/31 Tool incident has no established root cause; actual receiving-client, proxy, installed-host and production workload acceptance remain separate.
- **Installation and update:** official fresh-install and separate SHA-256-verified browser Update ZIPs target the actual preceding v3.0.2, v3.1.0 and v3.1.1 baselines, subject to exact package qualification. No new migrations beyond v3.1.1; v3.0.2 upgrades still require the earlier v3.1.0 migrations. Preserve a verified-restorable database/code/secret backup and follow [deployment and recovery](docs/DEPLOYMENT.md). Publication does not deploy any host.

Source acceptance and independent review: [Issue #363](https://github.com/AChWorks/mcp-gateway/issues/363), [PR #364](https://github.com/AChWorks/mcp-gateway/pull/364). See [configuration](docs/CONFIGURATION.md), [remote I/O contract](docs/REMOTE-IO-CONTRACT.md) and [field acceptance #330](https://github.com/AChWorks/mcp-gateway/issues/330).

# MCP Gateway v3.1.1

**Stable v3.1.1 — Connector-first Add Target presentation.**

- **Admin UI:** Remove the redundant global SSH quick-start buttons. The selected connector alone exposes its connection fields; the existing SSH method selector retains Direct, Managed Reverse and Manual Reverse options and native no-JavaScript links. Switching connectors preserves the shared identity draft and restores the correct submission/preflight state.
- **Compatibility:** No new migrations, MCP tools, configuration requirements, authorization changes or host setup changes. The 31-tool standard catalog is unchanged from v3.1.0.
- **Deployment:** The separate versioned browser Update ZIP targets the three actual preceding stable v3 releases, v3.0.1, v3.0.2 and v3.1.0, subject to exact package qualification. For installed v3.1.0, the schema is unchanged; older supported baselines still require the v3.1.0 migrations and a verified recovery set.

# MCP Gateway v3.1.0

**Stable v3.1.0 — Target authority, connector lifecycle and durable execution foundation.**

### Highlights

- **Independent Target transport, credentials and authorization:** Direct, Relay and managed Reverse routes now share an explicit transport authority and lifecycle. A route change or administrative availability change fences stale, not-yet-dispatched work without silently discarding valid credentials, past observations or possibly executed effects. Remote identity, semantic grant and credential material revisions remain distinct. A temporarily unavailable route does not silently fall back to Direct.
- **One verified access and execution boundary:** Target scope, role, deny, consent, client identity, and current connector binding are rechecked at the relevant dispatch boundary. Human and MCP/deferred origins remain distinct; no new universal permission or sandbox is implied. The Admin displays current route/verification evidence separately from credential state.
- **Durable Batch and retained SSH Jobs:** admission, possible remote effect and settlement are distinct journal states. Expiry/cancellation cannot authorize a stale attempt; uncertain work is never automatically replayed. Retained Job reads and late observations preserve original principal, remote peer/account and artifact identity, with fresh current authority for a new remote operation.
- **New `ssh-script-run` Tool:** explicitly stage a script over verified SFTP with an exact interpreter, byte/hash verification and one bounded monotonic deadline. This is separate from native exec and detached Jobs; no implicit retry, command rewriting or interpreter guessing. It requires command and file-write authority plus the documented remote POSIX/SFTP capabilities. Native SSH commands remain compatible. The full configured 512 KiB script and 360/600-second staged deadlines have isolated installed Direct and Relay evidence; a raw native exec argument, real client, proxy or operator host can have lower effective limits.
- **WordPress OAuth and provider compatibility:** preserve exact assertion/recovery intent after proven no-send failures; do not replay uncertain rotating-token effects. Real pinned installed WordPress Bridge/Adapter tests cover OAuth refresh/revoke, authorized dynamic Abilities, mutation/private transfer parity, and native Direct/Relay provider routing. Security patch dependencies are updated.
- **Migration and recovery:** eight v3-only migrations preserve current delegated access, separate route/SSH and credential authority, retain queued/admitted/possibly sent journal evidence, and record current Target check evidence. Previously dispatched or uncertain work is not resubmitted. Reviewed populated MariaDB upgrade/restart/independent-restore fixtures cover existing released v3 data. The separate Update ZIP is intended for actual published v3.0.0, v3.0.1 and v3.0.2 baselines; exact package checks must pass before publication.

### Installation and upgrade

Fresh installations use an empty database. Existing v3 installations use only the independently verified versioned browser Update ZIP, not the fresh-install ZIP. Before update, verify a restorable database and application/secret backup (including `.env`, application key, OAuth/Bridge keys, and relevant remote Job evidence). A managed-file backup alone is not a database rollback; after migration may have started, inspect recovery evidence before any restore. v2-to-v3 in-place updates remain unsupported.

### Qualification boundary

The source and isolated native/provider evidence is tracked in [#346](https://github.com/AChWorks/mcp-gateway/issues/346), [#154](https://github.com/AChWorks/mcp-gateway/issues/154), [#222](https://github.com/AChWorks/mcp-gateway/issues/222), [#130](https://github.com/AChWorks/mcp-gateway/issues/130), [#97](https://github.com/AChWorks/mcp-gateway/issues/97), [#284](https://github.com/AChWorks/mcp-gateway/issues/284), and [#328](https://github.com/AChWorks/mcp-gateway/issues/328). These are not production capacity promises, actual ChatGPT/WAN/CDN/physical multi-host acceptance, or unattended production Cron evidence. Operator-host installation and service-change acceptance remain separate under [#325](https://github.com/AChWorks/mcp-gateway/issues/325), [#328](https://github.com/AChWorks/mcp-gateway/issues/328) and [#330](https://github.com/AChWorks/mcp-gateway/issues/330). Publication does not deploy or migrate a running Gateway.

# MCP Gateway v3.0.2

**Stable v3.0.2 — Admin Connectivity presentation correction.**

### Changes

- **Admin UI:** Reverse SSH and Connection Relays page headings now say **Connectivity**, matching their existing AdminNavigation section. The pages, routes, permission checks, and underlying SSH/Relay behavior are unchanged.
- **Regression coverage:** Authenticated Owner feature tests assert page heading and active sidebar-section alignment; exact change passed independent review and CI in [PR #342](https://github.com/AChWorks/mcp-gateway/pull/342).
- **Deployment:** Publishes separate, SHA-256-verified fresh-install and browser Update ZIPs. Direct v3 updates are tested from published v3.0.0 and v3.0.1 baselines; no new database migrations or configuration changes were introduced by this release.
- **Acceptance boundaries:** Broader installed-host/UI and v3 acceptance remain open under Issues #325 and #330. Publishing a GitHub Release does not change the installed Gateway.

# MCP Gateway v3.0.1

**Stable v3.0.1 — maintenance and first v3 browser-update release.**

### Changes

- **v3 browser updater:** a separate SHA-256-verified Release Update ZIP supports upgrading an existing installed v3.0.0 Gateway to this v3 release, using the Owner-authenticated staged `/update/` flow. It preserves the current database, `.env`, encryption/OAuth/Bridge keys, users, Targets, Group rules, scheduler and host-managed public configuration; a restorable independent database/secret backup is required before production update.
- **Admin:** Connectivity now appears before System, making System the final sidebar group without changing route permissions or layout.
- **ArvanCloud:** a missing optional OpenAPI specification URL produces a specific, safely retained diagnostic code, readable next action and a pre-dispatch classification. The authenticated API remains usable without a catalog.
- **Acceptance:** real write/readback/Trash tests on dedicated WordPress Test, Relay-bound SSH/SFTP/Job tests and mixed Direct+Relay Batch acceptance are captured under Issues #330 and #284. Published content from QA was moved to Trash after verification.

Do not infer installation or deployment from GitHub release publication. v3.0.0 was the initial install; future releases provide a separate update package for installed v3 Gateways.

# MCP Gateway v3.0.0

**Stable v3.0.0 — first clean-install-only Gateway v3 release.**

### Changes

- **New installation only:** Install the verified v3 deployment ZIP using the HTTPS first-install Web Installer and a **new, empty** MariaDB/MySQL database. The tested v3 schema contains two fresh migrations and 46 tables; the installer creates the initial Owner, application keys and protected configuration, checks readiness and locks further installation. **Never** apply a v3 ZIP, updater or migration directly to an installed v2 database.
- **Unified access control:** Human Admin and authenticated MCP operations retain source-owned User roles and permissions, OAuth Client/Profile/Consent authorization, Target and Group access, direct/global Deny, Pause and connector-native credentials. Each pending Batch child rechecks current grants and original binding before dispatch. A visible Tool or registered Target never bypasses permission checks or downstream OS/provider identity.
- **Durable connector-neutral Batch:** The accepted Batch model supports SSH command execution and fixed read-only WordPress Bridge information, with signed previews, idempotent requests, durable parent/child journals, fair admission, status, cancellation and recovery. An unknown remote outcome is recorded and **never blindly replayed**. Batch selection counts and synthetic fixtures are not claims of measured live multi-host throughput.
- **Connector and client operations:** v3 source registers 30 standard MCP Tools; two optional native FileParams Tools remain disabled pending verified host arguments. Existing WordPress Abilities, ArvanCloud REST Targets, SSH Direct/Reverse/Relay paths, retained SSH Jobs and five typed SSH inspection/change Tools remain subject to their native authorization, trust and health checks. Actual installed Tool discovery and connected-provider behavior require separate acceptance.
- **OAuth lifecycle and diagnostics:** Source and isolated tests cover bounded access/refresh tokens, rotation, concurrency, lost-response recovery, revoke checks and actionable redacted error/correlation evidence. **Real long-idle ChatGPT OAuth continuity and downstream provider behavior remain separately unverified**, not a promise of perpetual authorization.
- **GNU AGPLv3 only:** First-party source is offered under `AGPL-3.0-only` with the complete unmodified FSF `LICENSE`, original ACh copyright and source/network obligations in `NOTICE`, and preserved independent third-party dependency licenses. Previous official MIT releases retain the grants made with their original artifacts; modified network deployments must meet the applicable AGPL source obligations.
- **Publication and package integrity:** The first stable v3 is published only through the manually approved exact-SHA, immutable-tag/release workflow. Its official assets are exactly `mcp-gateway-v3.0.0.zip` and `mcp-gateway-v3.0.0.zip.sha256`: **no v2-to-v3 browser-update ZIP**. Packaging checks include byte-identical first-party license/notice, dependency notices, real disposable MariaDB fresh installation and a fail-closed v2 upgrade guard. Older v2 releases keep their separate verified browser-update/recovery contracts.

### Installation and operational boundary

Download only the official GitHub Release assets, verify the matching SHA-256 checksum, extract to a private application root with the web document root pointing to `public/`, and complete `/install` against a **new empty database**. Set up and verify the real Laravel scheduler/cron and the relevant connector identities before use. Consult the [README](README.md) and [deployment and recovery guide](docs/DEPLOYMENT.md) for host prerequisites, backup, first-install verification and rollback planning.

**Release is not a Production cutover.** Preserve a complete, independently restorable v2 application/database/`.env`/`APP_KEY`/OAuth/Bridge/SSH state backup before any separately approved replacement or re-enrollment. Publishing a GitHub Release does not modify a running Gateway, connected Targets, credentials or databases. Real installed-v3 multi-role authorization, ChatGPT long-idle OAuth, WordPress/ArvanCloud connection, multi-host SSH/Batch capacity and final cutover/restore remain tracked by [Issue #330](https://github.com/AChWorks/mcp-gateway/issues/330).

## Historical releases

The supported product line is v3. Earlier release notes are preserved at the
[final v2 tag](https://github.com/AChWorks/mcp-gateway/blob/v2.7.3/RELEASE_NOTES.md)
and in [published releases](https://github.com/AChWorks/mcp-gateway/releases).
They are historical provenance, not current installation or upgrade guidance.
