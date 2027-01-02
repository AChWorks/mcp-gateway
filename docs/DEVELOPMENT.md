# MCP Gateway Development

This document owns the repeatable development and validation workflow. User-facing installation belongs in `README.md`; a published GitHub Release and an installed Production Gateway are separate delivery states.

## Baseline

The current bootstrap is intentionally a conventional PHP application:

- PHP 8.5 as the primary GitHub CI target; PHP ^8.4.1 remains the minimum Composer compatibility contract;
- Laravel 13;
- Composer 2;
- MariaDB 12.3 as the primary CI database target on GitHub-hosted Ubuntu; MariaDB 10.11 and MySQL remain practical compatibility targets;
- Blade/server-rendered frontend;
- no required Node.js build, Redis, queue worker, Docker, broker, or separate MCP daemon.

Common application tests may use in-memory SQLite when tests do not depend on MariaDB/MySQL semantics. The exact-tree-routed MariaDB concurrency gate and real update/release integration now run on PHP 8.5 + MariaDB 12.3; the explicit MySQL and older MariaDB/PHP compatibility contracts are preserved but not exhaustively rerun on every small edit. GitHub-hosted Ubuntu tests **do not prove** an installed Debian 13 + NGINX/PHP-FPM runtime, aaPanel host, or older stack. Verify those separately when an actual migration, release, or host-side change can invalidate their behavior.

## V3 release path (manual publication)

The original v3 project source uses `AGPL-3.0-only` (FSF license text in `LICENSE`, ACh copyright/source notice in `NOTICE`, Composer SPDX metadata). Deployment ZIPs include both files byte-identically and retain independent dependency copyright notices in `vendor/`; `bin/test_project_license.py` and package verification enforce this. Historical published MIT versions remain under the licenses originally distributed with them. An operator deploying a **modified** network-accessible copy must make that modified version's Corresponding Source available to its remote users as required by AGPLv3 section 13; the upstream source link alone is not a substitute.

The manually dispatched [Release deployment package](../.github/workflows/release-package.yml) workflow owns current v3 publication. v2 is not a supported in-place v3 upgrade source. Current v3 publication builds and independently verifies both the fresh-install ZIP and browser-update ZIP with their checksums from the same runtime tree. It checks the packaged installer on an empty disposable MariaDB, then verifies the browser update and backup integrity from the immediately preceding published Stable of the same major version.

A stable promotion updates `VERSION`, `RELEASE_NOTES.md` and the checked same-major baseline manifest together. Source candidate versions (`-rc.N`) must remain unique across distributed candidate HEADs. Official publication is a separate Owner-approved operation bound to the exact independently reviewed main SHA and stable version. The workflow verifies current source identity, package, license and immutable Release/tag policy, including create-once tag reservation and independent byte verification. CI never authorizes publication. README/Deployment and [#330](https://github.com/AChWorks/mcp-gateway/issues/330) must remain accurate. A GitHub Release does not deploy an installed host; any v2 cutover still requires separate backup, clean v3 installation, re-enrollment, DNS and rollback decisions.

## V3 clean-database development boundary

The v3 first-install path initializes a **new database**; it never migrates an existing v2 installation in place. `database/migrations/0001_01_01_000001_create_gateway_v3_schema.php` uses the committed `database/schema/v3-mysql.sql` for MariaDB/MySQL and `database/schema/v3-sqlite.sql` for isolated SQLite tests. The migration refuses any pre-existing tables or a populated migrations ledger, seeds only essential operational singletons, and refuses destructive baseline rollback. A failed partial install requires inspection and a new clean database; do not blindly rerun DDL. The schema SQL is **runtime code** and must ship with every release artifact.

The two v3 schema snapshots own the fresh-install baseline; the historical v2 migrations are not part of current source. A change to the v3 baseline requires a corresponding intentional schema and test update; do not regenerate it from production data. Subsequent additive v3 schema changes use new v3-only migrations and preserve existing v3 data.

Test the fresh path without a running database using the default SQLite test config:

```bash
php artisan test tests/Feature/Migration/GatewayV3FreshSchemaTest.php
```

For transactional correctness, use **only an isolated test MariaDB** (never installed Gateway data), set `APP_ENV=testing`, `DB_CONNECTION=mariadb`, a distinct `*_test` database and its credentials/socket, then execute `php artisan migrate:fresh --force`, selected test groups and schema comparison. These test cases may destroy test fixtures. GitHub CI uses MariaDB concurrency tests separately; SQLite success is not a claim about concurrency correctness. Verify `php artisan migrate:status`, the fresh operational singleton state and the packaged `database/schema/` files before promotion.

### V3 Batch developer validation (non-production evidence)

The shared Batch Core is integrated in v3 source; these developer checks alone do not prove installed-v3 behavior. Its two public capabilities are exact registered `ssh.command.run` and **only** read-only `wordpress.bridge.info`. The `target-batches` Admin JSON routes require normal authenticated browser Session/CSRF; the matching MCP tools derive their User, Client and Consent from middleware-verified OAuth attributes. Never accept caller-supplied User IDs, client hashes, Target addresses, arbitrary WordPress Ability names or PHP handler classes. The service's returned `batch_id` is a retained journal identity, **not evidence remote work has completed**. Poll `target-batch-status`/Admin `GET /admin/target-batches/{id}` and read per-Target outcomes; `outcome_unknown` is not automatically retryable.
For MCP polling, pass `view=summary` to return only the exact Batch state and aggregate counts, without fetching or decrypting child result bodies. Use `view=items` for paged per-Target state, timestamps, diagnostic references and `result_state` (`retained_unchecked` or `not_retained`); retained ciphertext does not prove its readability or the remote result. The default `view=full` preserves the existing paged result contract, including unreadable retained evidence. Admin continues to use the full view. Read the required full pages for acceptance or reconciliation; a summary cannot substitute for evidence.

Original Batch admission and response recovery are separate. Retrying the **same** `request_id`, User/source channel/stable Client identity, ordered canonical Target selection, capability, and argument/mode intent returns the existing journal even after Preview expiration, Target/ACL/credential drift, original consent revocation and legitimate OAuth reauthorization/profile-generation rotation. Current authenticated Web session or MCP User/Client/consent must still be valid and authorize **reading** the Batch. A new request always needs a current exact Preview and live admission authorization. The original authorization ID, resource and Client profile generation remain durable, immutable provenance, and the Worker continues to check **that original authority** before any unstarted remote effect: a new authorization cannot revive or replay it. Different User/Client/profile, disabled User, invalid current token, changed command/Target selection or operation input cannot recover another Batch; new `request_id` cannot bypass Preview validation.

The CLI Worker must finalize authoritative durable Child Journal state **before** publishing success Activity or returning CLI completion. If a second Worker has already reconciled an expired dispatch lease, the original late response remains separate unknown diagnostic evidence and may not overwrite the Journal or trigger replay. Deferred Activity is attributed from the saved User, source channel, verified OAuth client ID/profile and Batch identity (never from bearer/refresh tokens). Native SSH and WordPress failure stages, original downstream references and safe provider codes/details remain discoverable to the authorized actor/client through existing scoped `operation-diagnostics-read`; unrelated clients cannot read them.

Web and MCP share Batch request failure evidence. A typed admission denial retains its exact safe reason; unexpected creation/cancellation failures report an unconfirmed request, not a denial. Recover creation with the same request ID and inspect cancellation on the original Batch. A post-claim worker failure preserves the Batch/child/attempt reference and failure stage in Activity or the operational fallback log; it does not settle the journal or grant another dispatch. A failed settlement retains the bounded provider observation (observed status, safe native codes/details, exit code and downstream reference when available) separately from the unsettled journal. The exact attempt retains the same reference where storage permits, without altering state or replacing another reference. If attaching the reference or saving Activity fails, the operational fallback preserves the attempt and explicitly identifies the unavailable persistence; an unretained result body is not reconstructed. Lease reconciliation remains authoritative. Trusted local prerequisite failures retain their source-owned reason/message and proven not-sent state; arbitrary exception messages are omitted with typed cause/code and safe source-relative location where available.


A forensic two-process test reproduced signer-key replacement when two test processes used the same OAuth key paths. `ChatGptOAuthFlowTest` therefore overrides the **test-only** signing-key paths per process before key generation; controlled parallel and isolated tests passed. The earlier intermittent HTTP 401 was compatible with this race, but its historical causal chain was not directly instrumented. This change does not alter runtime OAuth configuration or rotate installed keys.

In the isolated application:

```bash
php artisan test tests/Feature/Batch --exclude-group=database-concurrency
php artisan gateway:batch-work --once
php artisan schedule:list
```

For true row-lock and concurrent-claim tests, run `php artisan test --group=database-concurrency` **only** with `APP_ENV=testing` and a deliberately disposable `*_test` MariaDB database. The concurrency tests call `migrate:fresh` on that DB and fork independent worker processes. The real pinned-SSH Batch tests reuse the same disposable loopback OpenSSH account, host-key pin and credentials as the CI `tests/Support/ssh-fixture.sh` fixture (`SSH_FIXTURE_ENABLED=1`); CI checks the real Batch class in the same PHPUnit JUnit result and fails if the proof is missing or skipped. A local source run without the fixture intentionally skips those tests, and even a successful loopback run is **not** a real multi-host capacity benchmark. The read-only WordPress cross-connector proof uses an HTTP fake and is **not** a live WordPress acceptance claim.
A separate nonproduction scale observation (1,000 isolated, registered SSH fixture Target records, no remote SSH dispatch) compared direct per-record authorization+binding checks against the new batched Preview path: 10 Targets 30→6 SQL queries, 100 Targets 300→5, and 1,000 Targets 3,000→17. At 1,000 the measured wall time changed from 3.070s to 0.711s and peak PHP heap was 38 MiB after the Preview. These are single local MariaDB Unix-socket measurements, not fleet capacity or network/CPU benchmarks. The temporary benchmark files are not part of the maintained checkout; the source-controlled `TargetBatchCoreTest::test_preview_batches_credential_and_config_io_instead_of_n_plus_one_target_queries` guards the Query shape.

Operators can adjust the five Batch active/worker defaults through Owner **Operational settings → Target Batch execution** (version-checked, password-confirmed, audited, with original `BATCH_*` .env values as reset defaults). `BATCH_LEASE_MARGIN_SECONDS` and `BATCH_SCHEDULER_LOCK_MINUTES` remain infrastructure/recovery policy in .env and must reflect measured runtime and scheduler behavior. Distinguish fleet registration size, selected Batch size and actual active worker count. One default scheduled CLI worker may execute children serially; launch independent CLI workers explicitly to enable real concurrent effects. No separate daemon, per-Target Agent or Redis broker is required. Source and CI checks do not authorize a Production deployment or migration.

Do not build/distribute a v3-to-v2 or v2-to-v3 update package. A major cutover requires a separate Owner-approved, backup-verified restoration/re-enrollment runbook. V3-to-v3 update support and real installed-v3 acceptance remain separately tracked in Issue #330; initializing the fresh database does not prove either.

## Install a development checkout

From the repository root:

```bash
composer install
cp .env.example .env
php artisan key:generate
```

Edit only the database values in `.env` for the local MariaDB database and account you created (use `DB_CONNECTION=mysql` instead when explicitly testing MySQL compatibility):

```dotenv
DB_CONNECTION=mariadb
DB_HOST=127.0.0.1
DB_PORT=3306
DB_DATABASE=mcp_gateway
DB_USERNAME=mcp_gateway
DB_PASSWORD=your-local-password
```

Then initialize and validate the application:

```bash
php artisan migrate
php artisan gateway:check
composer check
```

Run the local web server when needed:

```bash
composer dev
```

The health endpoint is `/up`.

## Administrator bootstrap

After migrations, create an administrator from the application host:

```bash
php artisan gateway:admin:create
```

Name and email may be supplied as non-secret options when useful:

```bash
php artisan gateway:admin:create --name="Gateway Admin" --email="admin@example.test"
```

The password is always requested interactively through a hidden prompt and is never accepted as a command-line option. It must contain at least 12 characters with mixed case, a number, and a symbol. The command normalizes the email address and relies on the `User` model's framework hashing cast; there is no committed/default administrator password, public registration route, or password-reset flow in V1.

The first local account created by the installer or `gateway:admin:create` is an enabled `owner` with all-Target recovery authority. Later CLI-created accounts are enabled `administrator` users with all-Target scope; use Admin access controls for least-privilege Operator/Viewer accounts and Target-specific restrictions.

Once the application is running, administrator sign-in is available at `/admin/login`. Owner-only user/access management is under `/admin/users`. Roles are permission ceilings; global permission checkboxes and per-Target rules only narrow authority. Target access is edited through a bounded, paginated fleet view, so access administration does not load the full Target fleet into one request. Per-Target rules support inherit/allow/deny scope plus capability denials, including read/write distinctions beneath the role ceiling.

Access-control mutations require the acting Owner's current password, preserve at least one enabled recoverable Owner, and record required bounded Activity evidence transactionally. Disabling a user blocks new login, invalidates existing Admin/OAuth-consent sessions on their next request, and makes existing MCP bearer tokens unusable because current user state is rechecked. The admin routes continue to use Laravel's stateful web session and CSRF middleware. Production continues to require the secure session settings checked by `gateway:check`; do not weaken HTTPS-only, encrypted, HTTP-only, or SameSite cookie behavior to make local authentication easier.

### Shared Target endpoint preflight and actionable errors

The connector-neutral **Add Target → Check endpoint from Gateway** action
is authenticated, CSRF-protected, separately rate-limited and **read-only**.
The Admin controller routes through the explicit `TargetConnectorRegistry`
to an implemented adapter opting into `TargetEnrollmentPreflight`.
That optional interface defines only its non-secret preflight validation
rules and returns a `TargetPreflightResult`. A future connector does not
inherit an arbitrary network probe just by existing in the registry.

`TargetEndpointPreflight` is the common transport-aware service reused
by the current supported connectors:

- **HTTPS** (`wp_ai_bridge` today): public HTTPS URL/origin, effective A/AAAA
  resolution, public-IP/SSRF policy. No HTTP request to the downstream
  WordPress site, TLS handshake, Bridge discovery or OAuth credential check.
- **SSH TCP** (`ssh_direct` today): the registered SSH host and port are
  parsed through `SshRegisteredEndpoint` and its existing
  `SshDialAddressPolicy`, including the public-address and maximum-DNS-answer
  rules. No TCP connection, independently pinned host-key check, SSH login,
  remote command or credential use. A result is not a trusted SSH peer.

A successful preflight displays the exact checked endpoint and binds the
result to the selected connector and its reviewed endpoint input fields.
Changing the connector, host, URL or SSH port invalidates the old success
in the shared Admin form, even if the operator later restores the same text.
No checked destination is retained as dispatch authorization.

DNS preflight is a **time-of-check snapshot**, never a cached authorization.
Every registration/operation must repeat its appropriate trust checks, DNS
and actual peer binding. HTTP and SSH retain their distinct protocol policies;
do not apply HTTPS/TLS semantics to SSH or use a generic caller-selected
host/URL to bypass connector admission.

All Target registration, preflight and origin-configuration redirects
reuse `TargetFormInput` to replay only allowlisted non-secret fields, and
never retain URL userinfo, query tokens, fragments or malformed origins in
session old input. Shared connection redirects also retain only
`OperationDiagnostics::safeContext` so the browser diagnostic panel can
present observed facts rather than generic fallbacks.

A policy rejection retains existing machine codes (`unsafe_target` for
HTTP, `egress_denied` for SSH) while carrying allowlisted, bounded
`outbound_rejection_reason`, an observed rejected numeric IP when relevant,
and its address class. A finite `outbound_address_source` differentiates
configured numeric IP literals (no DNS lookup) from actual resolver answers,
so a configured localhost address is not incorrectly blamed on /etc/hosts.
`incompatible_metadata` keeps its machine identity while displaying any
proven underlying outbound-policy cause. `OperationDiagnostics` is the shared boundary for
operator-visible summaries, concrete next steps, diagnostic references and
redacted evidence in logs; no per-connector diagnostic stack is added.
A loopback result identifies actual Gateway DNS/local override evidence and
suggests checking `/etc/hosts` when appropriate. User input, URLs with
credentials or signed query components, remote response bodies and
authentication secrets must not be copied into a diagnostic merely to
explain an error. Do not infer a remote effect or classify it safe to
retry from a local DNS rejection: the multi-step OAuth/SSH operation owns
its own effect/recovery certainty. New connector families reuse these
shared components when their real protocol and trust policy fit; unsupported
preflight stays explicitly unavailable, not guessed or silently successful.

## Diagnostic fidelity when adding failure paths

Reuse `ActivityRecorder`, `OperationDiagnostics`, and `CorrelationId` across
Admin, MCP, OAuth and connector operations; do not create a separate logging
backend. A failure handler should retain the original *observed* error code
and, when available, its source/stage, outcome certainty, proven dispatch
state and actionable next step. Use a stable bounded reason identifier for
failures that otherwise collapse to a protocol compatibility code, as the
OAuth client-authentication path does for `invalid_client`. Do not invent a
provider cause when only a generic downstream rejection was received.

Capture diagnostic context at the branch that knows the reason, not by trying
to reconstruct it from exception text after the fact. Store the context via
the existing safe/redacted Activity boundary so Admin and authorized AI use
the same evidence. Public protocol responses may remain generic, and all
logging is best-effort: failure of a diagnostic sink must not change an
operation, authentication decision or effect certainty. Never log tokens,
assertions, client secrets, passwords, signing keys, arbitrary request bodies
or payload-derived diagnostic identifiers. A new branch needs a focused test
for observed reason, public response stability and sensitive-value exclusion.

## Relay qualification

The disposable systemd fixture also verifies two SSH registrations with distinct login identities. It checks a real Target banner through the dependent Relay, stops the upstream unit, verifies that the second listener disappears and checks recovery without an operator restarting the second unit.

Run `go test -v ./...` and `go test -race ./...` inside `resources/relay` with the toolchain specified in go.mod. The tests run real loopback peers, a fixture-only TLS origin, binary round trips, restore, bad input and upstream outage. Run `vendor/bin/phpunit --filter 'ImportedRelayTest|ConnectionRelayAdminTest|AdminUiPresentationTest|TargetTransportMigrationTest'` at the application root. Verify actual Owner add, view, edit, disable, retry, deletion, restart, SSH/SFTP and HTTPS with disposable credentials in isolation. The systemd CI fixture verifies the optional installer alongside the native path. Do not place a test service on a production host.

## Admin UI foundation

The administration panel uses one small server-rendered visual system in `public/css/admin.css`. New Admin views must reuse this foundation rather than falling back to browser-native controls or creating a second page-specific design system.

**Required UI acceptance contract:** [Admin UI Quality Standard](ADMIN-UI-QUALITY.md). This covers every Admin page and future UI change, not just the screen that first exposed a layout defect. Before integration, check the shared spacing and form/action rules, narrow/mobile and desktop composition, keyboard/focus, error/empty/loading feedback, localization, dark mode and reduced motion in all affected states. Do not fix a repeated component defect with a new page-specific CSS margin; repair the shared selector/token and add targeted regression coverage.

Use these shared conventions:

- design values belong in the existing `--ui-*` tokens; avoid one-off colors, borders, radii, focus treatments, or control heights when an existing token fits;
- adjacent top-level panels and content grids/stacks share `.main-content > :is(.panel, .content-grid, .content-stack) + :is(.panel, .content-grid, .content-stack)` and `--ui-panel-stack-gap`; this covers panel-to-grid transitions as well as panel-to-panel. Use `.content-stack` for intentionally stacked panel groups, without extra child margins;
- every authenticated page shares the existing 106rem `--ui-workspace-max` and `.shell` centering/gutters for breadcrumb, header, heading/actions and main. Forms, inventories and settings use the same outer frame. `.admin-shell .panel` fills the available parent width, including intentional interior grid cells; do not add form/page-specific outer maxima or sidebar offsets. Form-focused pages may keep `@section('form-page', '1')` for readable standalone fields inside the full panel, without a separate workspace variant. Guest auth cards retain their distinct sizing;
- permission copy grows across the checkbox card, and scope badges use logical trailing alignment and safe wrapping regardless of title/help length. Keep the full label hit target and existing denial semantics;
- continuous explanatory prose remains source-ordered. AI-client profile guidance uses a labelled `.panel-note` with three `.lifecycle-card` articles in the responsive `.lifecycle-cards` grid; each carries its own decorative icon, heading and complete paragraph. Cards wrap/stack at narrow widths and large text sizes without reordering. No newspaper columns, stranded notes, extra elevated wrappers or duplicated layouts. Internal heading/field help may retain `.reading-width`;
- normal two-column form rows use `.form-grid`; `.content-grid` is reserved for intentionally asymmetric content/aside layouts;
- text/select controls belong in `.field`; selects use the shared custom appearance and must not rely on the browser-default arrow/chrome;
- boolean choices use the shared `.checkbox-option` treatment so the full label is the click target and checked/focus/disabled states remain consistent;
- permission-denial lists use `admin.partials.permission-option`. Human title, scope, and behavioral help come from `GatewayPermission`; do not duplicate permission explanations in individual Blade views;
- permission help must explain whether the permission is Gateway-wide or Target-scoped and, for Target-scoped permissions, that the effective Target scope comes from the user's scope mode, direct Target rules, and assigned Target groups. Permission descriptions must not imply creator ownership unless the authorization model actually enforces it;
- filters use `.filter-grid` + `.filter-actions`; tabular fleet/access views use `.table-wrap`, shared badges, and `.table-footer` for explanatory text plus actions;
- keyboard focus must remain visible, label/control hit targets must remain usable at narrow widths, and light/dark plus reduced-motion behavior must be preserved;
- the admin stylesheet URL is versioned from `VERSION`, so an application update cannot intentionally serve new Blade markup with a stale cached pre-update stylesheet.

Prefer a small markup adjustment that lets multiple pages share an existing component over adding view-specific CSS. A new reusable Admin interaction should extend this section and the shared stylesheet/partial at the same time.

### Group and user access collections

[Admin access workflows](ADMIN-ACCESS-WORKFLOWS.md) describes the member-first navigation, explicit selection and review contract. The four finite access contexts reuse a native POST collection form: save current-page choices before filtering/paging, keep actor/context/subject/intent-scoped draft baskets, then show a nonce-bound stored review. GET rendering and password-error recovery must never issue a fresh review token for old choices. Application services retain authority and atomic mutation ownership; session/UI state cannot grant access.

The optional initializer in the existing fingerprinted `admin.js` uses per-form WeakSet ownership to update counts and Select this page. It adds no new production asset, library or service and leaves native forms authoritative. Restriction labels must remain visibly negative (`Deny …`) while preserving the existing `denied_permissions[]` API and default SSH blocks.

### User account restriction form state

Fresh User edit GETs render current stored values; fresh create forms receive the role-eligible default SSH and Generic MCP Deny checks. Once native form input has been flashed after an unsuccessful submission, an omitted `denied_permissions[]` means an explicitly empty submitted set. Never fall back to unrelated stored/default checks in a reviewed draft. When the submitted Role and `generic_mcp_reviewed_role` differ or the review marker is absent, the shared unreviewed-role policy restores only required Generic MCP defaults/preserved denials before issuing a form for that Role; already eligible grants and deliberately reviewed draft choices remain intact. The view labels Saved/Unsaved/Defaults and counts current rendered controls without pretending to calculate effective role/group/Target authority. On invalid create/edit, a top-of-form error summary makes draft-versus-saved unmistakable. Existing-account edits reject newly selected out-of-role or Owner Deny choices before mutation, but allow unchanged prior checks through role downgrades instead of silently presenting a successful save with dropped choices. Existing request validation, SSH confirmation and application mutation rules remain authoritative.

The User Account/Create restriction editor derives role-ineligible options from `GatewayRole::permissions()` at first render and embeds only that same server-defined eligibility as metadata for the progressive `admin-forms.js` role switcher. **Operator/Administrator SSH commands and SFTP are role-eligible**, while the User Create defaults keep all three SSH Denies checked; saved existing-account choices must remain authoritative. On the first unsaved Viewer/Owner → Operator/Administrator switch, JS and native Role preview GET both present fail-closed SSH Denies so an unseen Role change never appears to grant three remote capabilities. Generic MCP follows its own role-eligible defaults for new accounts and newly eligible capabilities; the Owner can review the displayed role and remove those denies without a per-tool allowlist. Preserve deliberate in-form SSH and Generic MCP draft changes across subsequent Role switches, keep the real Owner/Selected Target confirmation and deny-only request contract, and do not mutate stored grants on GET. Out-of-role Deny choices are read-only, omitted from normal form submission and never treated as positive grants. Group and Target restriction forms intentionally reuse the unchanged non-role-aware control variant. The shared permission section separators and following role-unavailable disclosure use `--ui-panel-stack-gap` as a logical block-start margin *before* the divider/disclosure, including Group/Target siblings; CSS padding alone is not external card spacing.

The default retained Browser command includes `admin-user-state.cjs`; `bash bin/check-admin-external-authorization-browser.sh user-state-only` runs its guarded native create/save/list/reopen and empty-error-draft cases with JavaScript on/off. It reuses the existing isolated loopback grouping fixture and introduces no production route or runtime dependency.

### Admin Target enrollment and form intent

The canonical Targets > Add Target Blade page renders a common identity group plus connector-owned details. Choose the connector first; SSH method choices appear only inside its connector-owned fieldset. JavaScript switches connector/mode in place, while no-JavaScript connector links followed by SSH method links request the same server-rendered form. A route change invalidates any previous endpoint preflight evidence. The global setup view provides a short one-time host bootstrap checklist and an expandable technical readiness panel, without applying privileged changes. SSH offers Direct, Managed Reverse or Manual Reverse selection within the same fieldset; the existing ssh_direct connector is reused. Only the Managed choice posts to the existing Owner-confirmed pending enrollment endpoint and displays its one-time command. Manual/Direct retain the existing adapter with explicit owner approval for manual routes. The older standalone Managed GET redirects to this canonical form. Settings > Reverse SSH owns global host configuration and distinguishes an unconfigured state, saved but disabled, host setup requirements, locally Ready and Degraded. A saved state is not a remote connection.

The Managed Reverse connection option is available only when the bounded local pinned SSHD host-readiness assessor returns Ready. Source presentation and POST/reissue admission use the same service but check at their respective times; the request transaction independently fences configuration and policy drift. The Setup page reports current DB revision and pending publication after an uncertain Save, separate from Owner Repair failures.

Shared Admin navigation compares per-form baseline values with deliberate editing. Technical identifier controls annotated with data-admin-manual-entry and data-admin-server-value reject passive browser profile autofill; a reverted edit removes the old intent and a later passive replacement cannot override deliberately entered content. Current Owner password fields marked data-admin-requires-intent receive one shared, keyboard-operable confirmation checkbox in JavaScript-enabled Admin forms. Browsers can generate isTrusted input/change for silent autofill, so credential events never prove consent; the separate checkbox must be explicitly activated after the password is entered or chosen (including native password-manager selection), and any later field change or replacement invalidates that approval. The checkbox has no POST name and is not an unsaved data field. Without JavaScript the same native forms remain operational and backend Owner password verification is unchanged. Avoid time-based clearing, fake fields or suppressing actual validation drafts.

Test feature behavior with SshManagedReverseAdminTest and AdminUiPresentationTest. The standalone tests/Browser/admin-target-ux.cjs regression runs in real Chromium against only a disposable SQLite-backed loopback local Laravel fixture using tests/Support/external-authorization-browser-router.php. The fixture requires APP_ENV=local, GATEWAY_BROWSER_FIXTURE=1 and GATEWAY_ADMIN_EXPERIENCE_FIXTURE=1, an ephemeral application key and a local-only GATEWAY_BROWSER_BASE_URL. It covers SSH mode switching, technical autofill, dirty/reverted forms, credential interaction, saved global settings, responsive dark/RTL, no-JavaScript and non-Owner permissions. Never run browser fixture tests against Production or use production credentials.

### Admin shell and progressive navigation

The shared Blade shell owns permission-filtered Workspace/Access/System navigation, reading versus workspace widths, a keyboard skip target and the no-JavaScript-visible mobile navigation. Shared behavior is byte/release-fingerprinted and self-hosted. Production still needs only the existing PHP application; no Node process, CDN or client telemetry is introduced.

`admin.js` exposes idempotent `GatewayAdmin.init(root)` and emits `gateway:admin-ready`. `admin-forms.js` uses per-element WeakMap guards for the existing enrollment/preflight, SSH credential/host-key and operational reset widgets. Initialize new local widgets for both document load and this event, and clean up any persistent listeners when their shell is replaced.

`admin-navigation.js` enables pinned Turbo Drive only for reviewed internal Admin navigation destinations and Target read pages. The initial HTML opts out before JavaScript loads. Every form remains native (`Turbo.config.forms.mode = 'off'`); login/logout, external one-use OAuth handoffs, file transfers and undeclared routes are not intercepted. Do not turn the entire application or a grant-sensitive sidebar into a permanently retained frame.

The shared Admin operation-feedback contract uses app/Http/Middleware/CorrelatedAdminFeedback.php plus the layout Blade view, admin-navigation.js and admin.css. Native POST/redirect/GET outcomes AND authenticated GET-generated Admin redirects (WordPress OAuth callback success/failure, expired/reused authorization handoffs) get a cryptographically random, short-lived one-use _admin_feedback URL identifier; actual whitelisted feedback and safe old-input fields are encrypted in server-side cache and bound to the authenticated user, server session and exact redirect path/query, never placed into the URL. OAuth state/code and remote credentials must never appear in the result URL, and the publicly routable OAuth callback retains its original guest fallback without adding an authentication requirement. The intended destination GET atomically claims the result; unrelated same-session tabs must not age, display or steal it, including intervening requests after OAuth/handoff GET redirects. An ephemeral Laravel flash-source tag (retaining its historical session key for in-flight compatibility) suppresses only the native flash of that correlated redirect on a competing Admin GET; it must NOT remain as a 600-second session-wide suppression marker. A GET that generates fresh redirect feedback preserves its new flash generation even if it also consumes an earlier POST result, then separately correlates that GET response. No-JavaScript pages retain their one-use token until navigation; JavaScript clears the consumed query with history.replaceState without adding a history entry. Production must use a cache backend shared by all PHP workers and supporting atomic locks (the default file driver is valid on a single shared filesystem); per-process array cache does not provide cross-worker assurance. Results expire after 600 seconds, do not survive logout/session reset, and are never replayed from browser storage. If the cache is unavailable, Laravel flash fallback may provide basic feedback but cannot guarantee delivery under competing same-session requests; diagnose the cache rather than reporting a remote operation failure. Auxiliary transport logging failures must not replace an already-completed operation's HTTP response; diagnostic logs remain best-effort with safe exception-class context. Form-owned validation summaries (Target Add, User Add/Edit, access-batch selection) mark their local message as focusable feedback and suppress a duplicate shared shell banner. The reusable admin.partials.operation-diagnostic preserves safe category, summary, stage, next step and correlation both globally and inside Add Target. PHPUnit AdminActionFeedbackTest.php and tests/Support/admin_feedback_http_concurrency.py exercise one-shot/racing HTTP behavior; the full browser fixture tests this with and without JavaScript.

Admin pages explicitly disable Turbo snapshots and prefetch in addition to existing HTTP `private, no-store`. Back/Forward must fetch current server-authorized markup. Same-document history guards preserve unsaved native forms; declared local section/skip links replace the current fragment without adding untracked history entries. Modified clicks and no-JavaScript anchors retain native behavior. Native submissions temporarily exclude only the submitting form from its own departure guard; unrelated drafts retain unload protection even when an attachment keeps the document alive, and cancelled departures restore the submitted draft. Unsaved warnings compare the current editable form values (including checkboxes, files and credentials) with its post-initialization baseline, rather than trusting input/change events alone. Reverted and untouched forms are clean; server-flashed validation drafts remain guarded until saved or intentionally discarded. Hidden CSRF/revision metadata and action-only forms do not create false warnings. Browser-restored privileged pages revalidate the session. Keep URL/title/focus/current-link, error/loading status, no-JS fallback, asset-change reload and session/grant transitions under real-browser regression. A smooth transition is not evidence of faster server work or reduced bytes.

Turbo's vendored version, exact source/integrity and MIT notice are recorded in `public/js/vendor/README.md`. Review asset upgrades and keep every shipped public file in `bin/update-managed-public-paths.txt`; packaging must carry matching markup/assets atomically.

## Proportional validation and review cadence

Optimize for finished, verified changes rather than repeated ceremony.

During implementation:

- run the narrowest tests or static checks that can detect regressions in the surface being changed;
- do not rerun an already-green broad suite after every small edit when that edit cannot invalidate its evidence;
- keep actively changing work on an isolated branch; open a PR when it can benefit from review or PR-based CI, then request final independent review only after the meaningful candidate has stabilized;
- avoid independent review while the implementation is still moving materially.

Useful targeted commands include:

```bash
# One test file or one test method while iterating.
composer test -- tests/Feature/Admin/TargetManagementAdminTest.php
composer test -- --filter=test_specific_behavior

# Changed PHP files only when a whole-project pass adds no signal yet.
vendor/bin/pint --test app/Http/Controllers/Admin/TargetController.php tests/Feature/Admin/TargetManagementAdminTest.php
vendor/bin/phpstan analyse app/Http/Controllers/Admin/TargetController.php --memory-limit=1G
```

Use the normal broader commands at candidate freeze when their evidence is required. Do not add custom wrappers merely to hide standard Laravel/PHPUnit/Pint/PHPStan syntax.

At candidate freeze:

- inspect the full effective diff and acceptance criteria;
- run one full repository CI for the frozen candidate when the Issue/contract requires broad exact-candidate evidence;
- run the exact WP AI Bridge contract only when the effective change can affect Bridge/OAuth/MCP/site-routing/connector/HTTP compatibility; presentation-only, documentation-only, CSS-only, or unrelated administration changes do not justify a manual Bridge-contract rerun;
- request independent review only after the candidate identity and required validation are stable.

After a review finding or late change:

- validate only the remediation delta first;
- rerun broader checks only when the delta can invalidate their prior evidence or when exact-candidate policy requires a final full run;
- a fresh review should focus on the changed delta and closure of prior findings unless scope, assumptions, risk, or target identity changed materially;
- reuse unaffected green evidence when the later delta does not touch or invalidate what that evidence proved; do not replay identical checks just because the commit SHA changed;
- if the Issue explicitly requires exact-final-candidate broad CI, complete expected edits before that final run instead of repeatedly refreezing after cosmetic cleanup.

After integration:

- verify the integrated commit/tree and intended effective change;
- when a squash merge onto the unchanged target produces the same tree as the reviewed and validated candidate, do not manually repeat the same full validation solely for ceremony;
- repository-triggered `main` CI may still run as a safety net, but do not rerun successful jobs or repeatedly inspect full logs unless a failure, drift, or new evidence requires it.

If a validation layer fails, diagnose the smallest root cause and run the discriminating check first. Do not bounce between full CI and broad review while implementation is still incomplete.

## Fast, capability-driven changes without hiding regressions

When extending a supported Target/client, first distinguish **new Target inventory**, **new operation in a reviewed capability family**, **new connector transport**, **new security/permission class** and **new client OAuth identity**:

- A new registered Target or WordPress Ability (including an unfamiliar name) should need **no** Gateway public-tool/schema code or deployment change. Use a controlled changed downstream catalog and prove the existing family discovery/execute path works **when the user has the existing configured execution permission and WordPress permits it**. An unfamiliar or unclassified Ability is not a categorical denial: the latter uses the existing explicitly grantable `unclassified` permission. Separately prove a deliberately denied user remains denied.
- For a future MCP-speaking connector, discover real authenticated Target operation names/schemas and reuse protocol adapters; do not duplicate transport, permission/transfer logic or create one Gateway tool for each downstream version. Novel names and missing effect annotations should use the existing configured broad/unclassified permission when applicable, not an invented per-name ban. Still reject actual unauthorized privilege, identity or invalid protocol/schema requests.
- Test changed-operation-name/schema fixtures separately from a **new MCP protocol extension**: the first must not force Gateway code changes under the supported family; the second works when the required protocol method is actually implemented and both peers negotiate it. Exercise stale schemas, actual user/Target denials, wrong client/Target, feature-not-supported fallback and realistic hot-path calls. Cache metadata cannot grant permission; subscriptions are protocol-version-dependent and never guarantee external App refresh.
- Establish a representative performance baseline **before** adding abstractions, increasing or lowering payload ceilings or requiring extra services. Compare actual small payloads under a higher permitted cap, medium files, concurrent operations, round trips/SSH sessions, p50/p95 latency, PHP peak memory, CPU and transient disk. A tiny fixed cap is not a performance optimization by itself.
- Keep related fixes in one coherent slice; run targeted checks during editing, exact affected broad/security/contract checks only for a stable candidate, and preserve still-valid evidence. A documentation-only change does not justify manually rerunning SFTP/WordPress integration suites unless the changed material actually affects executable acceptance.

For product invariants, implementation boundaries and resource semantics use the [Master Specification](MASTER-SPEC.md), [Architecture](ARCHITECTURE.md) and [Remote I/O contract](REMOTE-IO-CONTRACT.md). Avoid numeric section citations that become stale when these documents are reorganized.

## CI evidence and integration decisions

A GitHub check is **not universally required** for every PR or merge. Apply review and tests to the actual changed behavior and risk. Reuse passing, exact-source evidence when unchanged code/contract remains covered; run the smallest useful targeted check when implementation changes, or stronger affected security, migration, transport and packaged-release checks when those surfaces change. Never waive checks that the repository currently requires or merge a known failing relevant check.

Documentation-only wording/navigation edits need review, not automatic product tests. Only a changed machine-owned release identity/history or configuration key inventory earns its focused metadata check. Changes to runnable procedures may need a targeted manual verification; ordinary prose is never a PHP/SSH/DB/browser/package trigger. Release publication has its own exact-artifact validation and Owner authorization independent of ordinary PR/merge cadence.

GitHub validation jobs are selected by the exact changed tree and may legitimately be skipped. Do not configure an unconditional required-status gate that blocks an otherwise acceptable docs-only PR for checks that legitimately did not run. Maintainer review and preserved relevant test evidence, not the raw count of green CI jobs, determine merge readiness. The router retains commit attribution as an author-identity provenance control; no product test or dependency installation is needed on a prose-only change.

## Deterministic validation

The normal repository checks are:

```bash
composer validate --strict
composer audit --locked
composer lint
composer analyse
composer test
```

`composer check` runs style, static analysis, and tests together. Use the full suite for shared runtime changes or explicit broad qualification, not every edit.

### Automatic validation routing

[CI](../.github/workflows/ci.yml) compares the exact checked-out candidate with the prospective merge first parent (PR) or preceding pushed commit. The [scope selector](../bin/ci-scope.py) owns test and lane routing. This avoids GitHub changed-file truncation and repeated workflow path lists. Draft PRs defer product validation; manual CI dispatch runs all lanes. A selector-only change runs its routing regressions; central workflow changes qualify actual wiring. An isolated application-test-step replacement qualifies that step only when all other workflow text is unchanged. Unknown executable paths or unavailable comparisons expand coverage.

Direct successful same-base PR receipts bind the repository, source, base and candidate fingerprints, actual executed selection and run attempt. The current exact tree delta is routed again before subtracting previously proven, unaffected PHP files, lint files, named browser/guard cases, MariaDB groups and independent job steps. Each receipt claims only its own executed selection, never skipped or transitively reused jobs. The application and MariaDB steps compare native PHPUnit discovery with JUnit results for every selected case, including data sets. A missing/failed/required-skipped case cannot credit its file or group. The hosted runner recognizes only the existing opt-in extended SSH timeout and SQLite-specific migration omissions in their respective modes. Other local environment-dependent skips remain available in normal PHPUnit; missing required hosted evidence fails visibly. Prior aggregate-only PHPUnit steps do not credit test files or DB groups; independent successfully executed steps remain reusable. Shared dependency/config/fixture changes invalidate affected proof; the installed matrix requires both pinned versions. Exact-HEAD RC candidate artifact distribution and manual full qualification are not bypassed. Missing, expired, incomplete or unverifiable receipts run the necessary checks. Live upstream availability is separately monitored; a successful source validation is point-in-time evidence, not a permanent live-service guarantee.

| Effective change | Automatic proof |
| --- | --- |
| README/docs prose, navigation, comments in Markdown | No product tests; existing attribution and lightweight scope inspection only |
| Config inventory and protected defaults | Focused shared configuration contract guard; unrelated config changes do not trigger it |
| Pure `.env.example` / `.env.testing` prose (whole-line comments) | Exact ordered active/commented assignments, single-line template syntax and file mode must be preserved. The shipped example retains the configuration contract guard; testing-only prose selects no product tests. Actual setting changes or ambiguous templates retain normal broad routing. Release identity/package inputs still select the package lane. |
| Release identity or baseline-selection inputs | Focused release metadata; actual baseline/version/packaging inputs also qualify the package lane |
| Specific PHPUnit test | Changed test and relevant DB/SSH fixture if it needs them |
| Pure PHP comment/whitespace edit | No product tests when native PHP token comparison proves identical executable tokens and file mode and the machine-checked contract is unchanged; preserve docblocks, tool directives, strings, line-sensitive code and uncertain syntax |
| Isolated visible Blade label or copy | No product tests when a literal-only change has no identified consumer; direct text assertions/selectors retain their affected tests. Dynamic, structural, or ambiguous changes retain normal routing |
| Admin presentation/CSS/JS | Relevant Admin PHP tests and affected browser scenarios; CSS/JS runs visual scenarios without unrelated HTTP races; no update matrix |
| Isolated SSH, WordPress, Arvan, Generic MCP, REST or OAuth surface | Related application/adapter and cross-connector tests; DB/real transport/browser lanes when owned by that scope. Shared HTTP API changes cover both REST connector families; outbound MCP covers WordPress and public/private Generic MCP; downstream OAuth covers all consumers. Generic connector operation/catalog changes select their actual local consumers and installed independent peer matrix, not unrelated systemd/Reverse/browser scenarios. Downstream callbacks, Bearer challenges, scope and identity primitives share this ownership; inbound-only OAuth remains separately routed. Unknown or shared authority changes retain broad proof. |
| Shared Relay authority, route resolution or binding | Cross-provider REST, Generic MCP, WordPress, Arvan and native SSH/Relay consumers, installed peer matrix, actual admin/browser cases; Reverse only where its route is affected. Host-only Relay provisioning and SSH-specific dialing retain their own native proof. |
| Shared authority, routing, framework/bootstrap/schema or unknown runtime path | Conservative broad application checks; applicable isolated integration lanes, including installed peers for unclassified application runtime. |
| One standalone updater regression or publication guard | Its own guard only; package integration is selected by actual package/upgrade inputs |
| Persisted custody, uploaded REST document graph or grant recovery inputs | Existing populated native package backup/restore fixture (plus affected local/provider tests). Ordinary REST dispatch, operation serialization, projection and presentation do not independently select this lane. |
| Package/updater/installer/schema/dependency/Version or public layout | Actual package and supported release-baseline upgrade and backup proof |
| Exact Bridge contract fixture or pin | Pinned external Bridge test; installed mixed acceptance instead covers changed Gateway runtime |
| Upstream ChatGPT CIMD behavior | Focused live public metadata compatibility; scheduled/manual monitor remains independent |

Pint checks changed PHP files; PHPStan analyses the application when its source contracts change. MariaDB runs only affected annotated test files within each group, expanding to entire groups for shared DB contracts or removal of old group coverage; it never substitutes SQLite for real locking or query-plan evidence. Classes that unconditionally require MariaDB carry a class-level `mariadb-only` group and run only in that real lane; portable/mixed classes retain their applicable SQLite cases. The real SSH Batch class must execute without skips in its selected PHPUnit run. The systemd-only SSH Job class executes in the dedicated systemd fixture, not as a guaranteed skip in the general PHPUnit job. The update lane builds and verifies a deployment tree once, derives the update ZIP from that same tree, and tests the actual supported released baselines. Publication remains a separate exact-SHA Owner-approved workflow with its own artifact and recovery qualification. A passing PR is not an installed host or public release. Browser qualification uses the pinned Playwright headless shell; install required system/font dependencies only if missing. Disposable SSH/reverse/installed runners install only missing OS packages. The package-prerequisite check is tested with fake package-manager commands, without modifying the developer host.

For local routing inspection: `python3 bin/ci-scope.py --base origin/main --head HEAD`. The routing regression is `python3 tests/Support/test-ci-scope.py`.

Keep encrypted-key verification in dedicated real OpenSSH cases. Other native authority/transfer tests may use the private same-key fixture copy without repeated passphrase derivation, only after its public identity is verified against the original. Never reuse a production key or relax production decryption or admission semantics for speed.

The real systemd Job lane also qualifies a 512 KiB retained script through the registered native Relay using its existing pinned loopback SOCKS fixture. It verifies stored script length and SHA-256 from an independent Direct Target, both complete output streams and exit, original Job history, no remote output during administrative Relay disable, exact-request recovery without relaunch, re-enabled-route continuation and product pruning with independent absence checks. The SOCKS listener stays running during this authority test; the installed mixed suite separately proves actual listener outage. The managed Reverse enrollment lane invokes the same 512 KiB staged synchronous script assertions as installed Direct/Relay, through the actual enrolled Reverse listener and application MCP handler. These two fixture lanes exercise real OpenSSH/systemd or Reverse transport, not external HTTPS SDK deadlines, production WAN, physical multi-host throughput, or actual operator-host acceptance.


Do not shard a retained long-running suite by default. First compare fixed runner/service/setup cost with the test body. Introduce shards only when non-overlapping isolated shards materially shorten the same-workload critical path after trigger/duplication cleanup, and verify aggregate completeness and isolation. Keep exact timing evidence in the active optimization Issue/PR rather than hard-coding transient runner measurements into this durable workflow guide.

## Release package validation

The official deployment ZIP has a permanent clean-artifact invariant. Do not handcraft a release ZIP and do not copy the development checkout or its existing `vendor/`, `storage/`, or `bootstrap/cache/` into a release artifact.

Use the repository-owned path:

```bash
bash bin/build-release-package.sh mcp-gateway-local
bash bin/verify-release-package.sh dist/mcp-gateway-local.zip mcp-gateway-local
```

`build-release-package.sh` creates a new staging tree, installs the committed lockfile directly with `composer install --no-dev`, prunes only demonstrably non-runtime dependency material, emits empty writable runtime directories, and creates a deterministic ordered ZIP. `verify-release-package.sh` extracts that ZIP and fails closed on unexpected top-level files, repository/development metadata, dependency dev/docs/example material, transient storage state, source-only Composer metadata, or broken runtime behavior.

For the browser-update artifact, build it from the already verified runtime staging tree and then verify its fail-closed package shape:

```bash
bash bin/build-update-package.sh mcp-gateway-update-local dist/mcp-gateway-local
bash bin/verify-update-package.sh dist/mcp-gateway-update-local.zip
```

The permanent `public/update.php` and temporary ZIP entry are built from one source file. The installed online coordinator in `app/Support/Updater/` pins the official numeric GitHub release/asset identity, uses the same package checksum and existing engine, and runs an independent native PHP worker with separate HTTPS Stage and Finish requests to the configured site origin. This preserves the actual web SAPI and its runtime cache boundary instead of relying on CLI-only opcode invalidation. Publication emits the machine-readable supported baseline marker from the existing `bin/released-baselines.txt`; release selection must not invent a direct upgrade path. The permanent public file belongs in the existing managed-path manifest, never in the temporary directory. No online fixture transport or test-only release is shipped. The release and update-package workflows run `bin/test-v3-online-updater.sh` against installed deployment and update ZIPs on a disposable database. The harness instruments only its isolated installed baseline to serve synthetic release metadata and assets; the worker and target runtime follow the real HTTPS flow. For local native Nginx/PHP-FPM acceptance, set `GATEWAY_ONLINE_QA_WEB=nginx` on a host with those tools; both this profile and `GATEWAY_MANUAL_QA_WEB=nginx` for `bin/test-update-package.sh` run the exact maintained Nginx example with only isolated listener, paths and TLS substitutions. Set `GATEWAY_ONLINE_QA_RECOVERY=1` for the interrupted Stage/recovery and lost-Finish-response scenarios; CI exercises both normal and recovery modes. Set `GATEWAY_ONLINE_QA_BROWSER=1` with the existing development Playwright/Chromium prerequisites to check the authenticated page at mobile, tablet and desktop widths in light and dark mode.

The update ZIP must contain only private root `update/` staging and the minimal temporary `public/update/` entrypoint. Extracting it into an installed application root must not replace any normal application-managed path before the administrator explicitly confirms the update in the browser. The full production runtime payload stays under private `update/payload/`; `.env` and `storage/` are never included in that payload.

`bin/update-managed-public-paths.txt` is the canonical, append-only ownership list for normal public runtime files. Add every newly shipped `public/` file to it. Do not remove an old Gateway-owned file path merely because the current payload no longer ships that file; retaining the path lets later updaters remove stale Gateway files without claiming the rest of `public/`.

The MariaDB-backed `Update Package` workflow downloads and SHA256-verifies **the previous same-major Stable** recorded in `bin/released-baselines.txt`, installs it independently, stages the candidate update ZIP as an operator would, authenticates through administrator login, obtains CSRF state, and exercises `/update/` through both browser-update phases. The canonical `bin/test-released-baseline-parity.py` guard cross-checks the manifest with `VERSION` and the latest stable release-note headings and fails if any release/update workflow stage silently omits the selector. Each new stable release must advance this manifest to the single immediately preceding published Stable of the same major version. Skip RCs. The integration test verifies:

- the live application remains unchanged immediately after ZIP extraction;
- guest `/update/` access cannot trigger mutation and is redirected to administrator login;
- installed/target version and integrity/preflight state are exposed only through the authenticated flow;
- `.env` and persistent private state survive unchanged;
- a protected, non-Gateway `public/.user.ini` plus an unknown file inside a shared public subdirectory survive both successful update and forced pre-migration restore unchanged;
- stale application-managed files absent from the new release are removed;
- a conflict on an explicitly Gateway-owned public file is rejected pre-mutation with the exact path while unknown public paths are ignored;
- Laravel maintenance/cache/migration/`gateway:check` postflight completes;
- the private code backup exists, excludes host-managed public state, and backup count remains bounded;
- a different pre-migration installed-runtime failure automatically restores only from a separately revalidated intact backup, leaves migration state unchanged, resumes service, and clears updater state;
- `bin/test-update-backup-integrity.sh` separately removes and content-corrupts a backed-up managed file after staging and proves both rejected backups stop before migration, do not trigger destructive restore, keep the candidate runtime unchanged, retain maintenance mode/state/backup evidence, and leave migration state unchanged;
- same-version, downgrade, tampered-package, symlink-package, and invalid-target cases fail before mutation;
- successful completion removes private update state, root `update/`, temporary `public/update/`, and the exact canonical uploaded update ZIP/checksum, leaving the permanent authenticated `/update/` page available from v3.6.0.

The fresh-install verifier also boots Laravel from the extracted package, rebuilds the Laravel package manifest, checks routes and Composer runtime identities, runs the web-installer preflight, and performs a migration smoke test. Dependency license/notice files and runtime resources are intentionally retained even when they add size.

The installed-update fixture seeds the actual released package with native non-production SSH, WordPress and Arvan Target credentials, a released-package-generated Relay onboarding key (exact registration/public key/ciphertext and opened private-key digest checked after each update/restore/restart), and configured Managed Reverse provider settings, enrollments and retired listeners; queued, obsolete and dispatched work; pending OAuth flow/refresh/revocation; and delegated permission/settings data. It compares retained data and exact authority conversions, takes a native consistent database dump, restores it into the explicitly disposable empty test database, verifies the original schema/row digest with the original application key and resumes candidate migrations after deterministic process exits at real executed SQL boundaries (including committed DDL, partial queued conversion and uncommitted credential/observation changes). The resumed migration ledger, full table/index/foreign-key/CHECK definitions, retained records and imported observations must agree with the uninterrupted installed update. Each applicable interruption must return the exact SQL marker and exit 86 before the migration ledger records it; an intentionally unmatched checkpoint must fail both standalone PHP processes (exit 1), then the verified baseline is restored again before the positive interruption test. The same disposable harness supports focused MySQL qualification with `UPDATE_TEST_DB_ENGINE=mysql` (native mysql/mysqldump) and `V3_RELEASE_TEST_DB_CONNECTION=mysql` for the fresh-install verifier. The defaults and the rolling release gate remain MariaDB. Schema comparison treats only redundant explicit character-set spelling with the same table-default collation as equivalent; data, effective collation and constraints remain checked. This tests database restoration and selected migration-process interruptions independently of the updater's managed-file backup; it does not grant permission to restore an operator database or imply live-provider interoperability.

The package lane runs both artifact builders/verifiers only when package, installer, updater, dependency, schema, managed public layout or version semantics can change. Release publication must repeat the real browser-update integration (`bin/test-update-package.sh`) and backup-integrity fail-safe regression (`bin/test-update-backup-integrity.sh`) against **every supported preceding same-major stable release in the manifest** and exact candidate artifacts before publishing a new release. Older direct upgrades are outside the Owner-approved compatibility promise, not silently treated as proven by green CI. This is deliberate: tests generate ephemeral keys/cache/session state in the development checkout, release packaging must prove that none of that state can leak into operator artifacts, the current production upgrade path must be exercised directly, and the updater's recovery boundary must remain fail-safe when its own backup is missing or corrupted.

`RELEASE_NOTES.md` owns the operator-visible notes for the version currently declared in `VERSION`. CI and release publication require its heading to identify that exact version so a future VERSION bump cannot silently publish stale release highlights.

The browser-updater recovery semantics are one state machine across implementation, tests, operator documentation, and release notes. Any change to that state machine must update `README.md`, `docs/DEPLOYMENT.md`, the relevant repository-owned updater regressions, and release-note behavior in the same reviewed change. Any future change that alters application runtime files, Composer dependencies, updater logic, package scripts, or release packaging must keep the applicable gates green at the candidate/release boundary that owns that proof. Ordinary runtime-code iteration does not require the full released-package browser-update integration on every synchronization when updater/package/schema/dependency behavior is unchanged; release publication still requires the exact-candidate browser-update and backup-integrity proofs. If a new legitimate runtime file is required, update the builder/verifier intentionally in the same reviewed change rather than weakening the hygiene checks broadly.

## Real Chromium Admin external-authorization regression

The Admin CSP intentionally retains `form-action 'self'`, so an HTTP assertion about a 302 redirect alone cannot prove that browser authorization works. The source-controlled `Admin External Authorization Browser` GitHub workflow uses a loopback-only disposable Laravel/SQLite instance, its own signing keys, a simulated HTTPS provider, and real Chromium. It checks **POST → 303 → internal GET → external provider**, production-equivalent Admin security headers, no duplicate POST, JavaScript-disabled mobile navigation and rejection of unrelated cross-origin forms. No live WordPress or Production host is used.

Run it locally only in a disposable development checkout with Composer, Node, the pinned `playwright@1.61.1` package and its Chromium browser installed:

```bash
npm install --no-save --no-package-lock --no-audit --no-fund playwright@1.61.1
npx playwright install chromium
bash bin/check-admin-external-authorization-browser.sh
```

The same command first runs a controlled **multi-worker HTTP race** using independent loopback PHP listeners sharing encrypted file-backed sessions and atomic file cache. Two simultaneous handoff GETs must produce exactly one provider document; a delayed unrelated Admin session writer deliberately restores an old handoff entry, which must still be rejected. To run only this HTTP concurrency regression with PHP and Python (without Node/Chromium), use `bash bin/check-admin-external-authorization-browser.sh concurrency-only`. The default command always runs both the race and actual Chromium. The harness explicitly enables the isolated `tests/Support/external-authorization-browser-router.php` router, binds `127.0.0.1` only, creates ephemeral credentials/database/cache and removes the temporary fixture at exit. This development check is not a production dependency, replaces no unit/feature/OAuth-contract tests, and cannot establish real WordPress consent acceptance.

## MCP bootstrap compatibility fixture

`/_internal/mcp-bootstrap` exists only to prove the Laravel/PSR/MCP SDK integration during bootstrap. It is disabled by default and returns `404` unless both of these test-only settings are supplied:

```dotenv
MCP_BOOTSTRAP_FIXTURE_ENABLED=true
MCP_BOOTSTRAP_FIXTURE_TOKEN=an-ephemeral-test-token
```

Do not enable this fixture in production. The integration test starts an isolated local Laravel process, sends an explicit bearer token through the official MCP PHP client, exercises Streamable HTTP, lists the controlled fixture tool, and then shuts the process down.

The production `/mcp` endpoint is independently implemented by [`GatewayMcpEndpoint`](../app/Infrastructure/Mcp/GatewayMcpEndpoint.php) under [`routes/mcp.php`](../routes/mcp.php); do not promote the test-only bootstrap fixture into the production request path.

The production `/mcp` path is modern-first on MCP `2026-07-28`. Modern requests are stateless, carry request metadata/capabilities in `_meta`, and use the required MCP routing headers (`Mcp-Method` and `Mcp-Name` where applicable); they do not rely on `initialize` or `Mcp-Session-Id`. Integration tests exercise modern `tools/list` and `tools/call` and verify that no session ID is returned.

The same endpoint intentionally retains SDK compatibility with 2025-era handshake clients. Only that legacy path needs cross-request session continuity. Because the SDK in-memory store does not survive ordinary PHP worker/request boundaries, legacy compatibility uses `FileSessionStore` under `storage/framework/mcp-sessions` with bounded TTL (`MCP_SESSION_TTL_SECONDS`, default `3600`). That directory is private application state and ignored by Git. A future multi-host deployment would need shared durable storage only if legacy session compatibility is retained across hosts.

For the production endpoint, preserve the SDK's DNS-rebinding/Host protection and configure the exact canonical Gateway hostname. Localhost-oriented defaults are appropriate for the bootstrap fixture but are not a reason to disable host validation.

## Locked protocol dependencies

The bootstrap deliberately isolates protocol packages behind `app/Infrastructure` adapters.

- `mcp/sdk` `0.9.0` — official PHP MCP SDK; owns MCP server/client framing and Streamable HTTP behavior. This replaces advisory-affected `0.8.1` (GHSA-f4rf-6ghj-mhr6); Gateway's OAuth routes still use its own controllers and must not rely on SDK OAuth middleware for request limits.
- `symfony/psr-http-message-bridge` `8.1.x` — converts Laravel/Symfony HTTP Foundation requests and responses at the SDK boundary.
- `league/oauth2-server` `9.4.1` — owns authorization-code, PKCE, access/refresh-token issuance, rotation primitives, signed access tokens, and token/code revocation semantics.
- `firebase/php-jwt` `7.1.x` — owns JWK parsing and RS256 client-assertion signature verification; Gateway policy still validates exact client/claims/audience/lifetime/replay.

Composer's lockfile is authoritative for transitive versions. Dependency upgrades require release-note review plus the focused MCP/OAuth compatibility tests; do not widen these constraints casually while the MCP SDK remains pre-1.0.

## OAuth boundary selected by bootstrap

`league/oauth2-server` does not natively authenticate OAuth clients with `private_key_jwt`. Its confidential-client path expects a client secret, while the current ChatGPT/WP AI Bridge contract uses Client ID Metadata plus signed `private_key_jwt` client assertions.

Therefore the Gateway authorization server uses this split:

1. a Gateway-owned OAuth edge adapter validates the exact approved client identity, metadata/JWKS, `private_key_jwt`, audience, signature, expiry, and replay rules;
2. only a successfully authenticated request may reach the League authorization-server lifecycle;
3. League owns authorization-code/PKCE validation and access/refresh-token issuance/rotation primitives;
4. Gateway persistence adapters implement League repository interfaces and durable revocation state;
5. token issuance, authorization-code cryptography, and refresh-token generation are not reimplemented by application controllers.

The ChatGPT-facing implementation preserves that split: only adapted authorization-code/refresh grants are exposed, raw token/code/assertion values are not stored as application records, and revocation invalidates the durable authorization that all related token records reference.

## ChatGPT-facing OAuth/MCP development

Generate a local/test signing pair outside the public web root before running runtime readiness checks:

```bash
php artisan gateway:oauth-keygen --env=testing --force
php artisan gateway:check --env=testing
```

Production must use its own generated keypair and must not reuse test keys. `gateway:check` verifies a matched readable keypair, restricted key-file permissions, location outside `public/`, private filesystem non-serving, encrypted administrator sessions, HTTPS `APP_URL` and HTTPS-only session cookies when `APP_ENV=production`.

The stable public protocol paths are:

```text
/.well-known/oauth-protected-resource/mcp
/.well-known/oauth-authorization-server
/oauth/authorize
/oauth/token
/oauth/revoke
/mcp
```

`/oauth/authorize` assumes an already authenticated Gateway operator session and performs explicit consent. The login/logout UI remains owned by the administration-panel workstream; do not add a second authentication stack to the OAuth controller. Authorization responses include RFC 9207 `iss` and the authorization-server metadata advertises that behavior.

The required OAuth resource scope is `mcp`. For the fixed ChatGPT client, an approved `mcp` authorization is refreshable even when ChatGPT omits `offline_access`, because the client must be able to renew the bounded access token without a manual reconnect. `offline_access` remains accepted and advertised for compatibility. Refresh rotation, replay protection, expiry, exact client/resource/user binding, and authorization-wide revocation remain mandatory. If a refresh credential authorized for `mcp offline_access` is explicitly narrowed to an `mcp` access token, the Gateway does not issue a successor refresh token: RFC 6749 permits the narrower access token, while any replacement refresh token would have to retain the predecessor refresh token's identical scope.

The complete public Gateway MCP Tool names, schemas, annotations and limits belong to [`GatewayMcpEndpoint.php`](../app/Infrastructure/Mcp/GatewayMcpEndpoint.php) in the **selected source revision**. Its Target inventory/context, WordPress Ability discovery/execution, SSH command/file and retained Job families, and ArvanCloud REST catalog/request tools are deliberately independent of the registered Target count. Do not maintain a second dated four-tool catalog in this development guide, restore retired `sites-*` aliases or register a public Tool per Target or downstream WordPress Ability. A compatible new WordPress Ability is discovered through the existing authenticated Target-scoped family, not a public Gateway Tool publication.

To verify the currently configured public ChatGPT CIMD/JWKS contract without printing key material:

```bash
php artisan gateway:oauth-client-check --refresh
```

The command validates the *currently published* compatible ChatGPT client metadata/JWKS identity against the reviewed Gateway profile and reports only safe compatibility metadata and usable-key counts—not JWK values, private keys or assertions. Never embed a previously observed external client's live redirect/JWKS snapshot as a permanent development assumption.

OAuth integration tests use generated controlled RSA keys and a mocked ChatGPT CIMD/JWKS fixture. They cover resource/scope/redirect binding, S256 PKCE, wrong client/signing key/algorithm/key ID, assertion audience/expiry/`jti` replay rejection, authorization-code expiry/single use, refresh rotation/reuse/scope narrowing, RFC 9207 issuer stamping, modern MCP `2026-07-28` stateless routing, legacy 2025-era compatibility, MCP bearer validation/tool discovery/calls and revocation without requiring owner credentials.

The Laravel `local` filesystem points at `storage/app/private` and **must keep `serve=false`**. Enabling Laravel's local-disk serving would expose private application storage through generated routes and is prohibited.

## OpenLiteSpeed note

The official MCP SDK emits Streamable HTTP/SSE responses and sets response headers intended to discourage buffering. The exact OpenLiteSpeed/LSAPI buffering and long-response behavior must still be verified on the deployment stack before production delivery. Do not infer nginx-specific directives as an OpenLiteSpeed configuration.
