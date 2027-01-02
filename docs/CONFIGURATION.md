# MCP Gateway runtime configuration (.env)

This is the **operator-facing reference** for the environment keys shipped in `.env.example`. It describes their effective meaning in the current application configuration; it does not promise that arbitrary Laravel / PHP environment variables are supported Gateway features. The canonical values in an installed instance are its **private** `.env`, not this sample file. Never publish the real `.env` or secrets in a support ticket.

For fresh installs, the HTTPS web installer writes a production `.env` and generates the application and two separate signing keys. The source/Artisan installation path starts from `.env.example`. Already-installed gateways can adjust supported settings in their existing private `.env`; **never** rerun `/install`, rotate `APP_KEY`, regenerate signing keys, or re-enroll Targets just to change a session timeout.

## The most common question: how long does a login last?

`SESSION_LIFETIME=120` means **120 minutes of inactivity**, not two hours after login regardless of activity. The web `session` guard is shared by **Gateway administrator and ordinary Gateway user logins**; no separate administrator-only or per-user session TTL is implemented. An active user can remain signed in beyond that idle interval. Explicit logout and disabling a user can end a session earlier. The permanent and temporary browser updaters reuse this web session but independently requires an enabled **Owner** for preflight and fresh Start; ordinary Dashboard access is insufficient. Its **own continuation** has an additional fixed 30-minute deadline; `SESSION_LIFETIME` does not extend that deadline.

Example for an eight-hour idle timeout:

```dotenv
SESSION_DRIVER=file
SESSION_LIFETIME=480
SESSION_EXPIRE_ON_CLOSE=false
SESSION_ENCRYPT=true
```

`SESSION_EXPIRE_ON_CLOSE=true` creates a browser-session cookie rather than a persistent cookie; browser restore behavior can vary. It is *not* a separate role-specific expiration policy. If you need a strict maximum session age or separate admin/user limits, those are **not currently configurable** by an `.env` switch and require an intentionally designed application change.

Do not confuse the web-login session with:

| Parameter | Default | Meaning |
| --- | --- | --- |
| `SESSION_LIFETIME` | `120` **minutes** | Inactivity limit of browser login for all Gateway web users |
| `MCP_SESSION_TTL_SECONDS` | `3600` **seconds** | Legacy cross-request MCP SDK session storage, not the website login |
| `OAUTH_AUTH_CODE_TTL_SECONDS` | `600` **seconds** | One-time OAuth authorization code |
| `OAUTH_ACCESS_TOKEN_TTL_SECONDS` | `3600` **seconds** | Gateway-issued OAuth bearer access token |
| `OAUTH_REFRESH_TOKEN_TTL_SECONDS` | 15552000 **seconds** (180 days) | Issued rotating Gateway Refresh Token TTL; existing private .env and issued tokens remain unchanged. WP AI Bridge controls its credentials independently. |
| `BRIDGE_OAUTH_FLOW_TTL_SECONDS` | `600` **seconds** | Gateway-to-WordPress authorization-flow state |

Changing one timer does not implicitly extend any of the others. Do not assume existing issued tokens are retroactively extended by an `.env` edit.

## Make configuration changes safely

1. Verify the **installed release** and its release-specific runbook first. Do not edit during an active installer, browser upgrade or recovery; resolve the current operation first.
2. Create a restricted backup of the existing `.env` and preserve your separate database backup and both signing-key pairs when performing an upgrade. Do not send the backup to chat, logs or public storage. Avoid printing secrets in terminals captured by a support session.
3. Edit only the intended key in the **installed application's private** `.env`; keep production `APP_ENV=production`, `APP_DEBUG=false` and canonical HTTPS `APP_URL`. Preserve the file's ownership and restricted permissions.
4. If Laravel config is cached, the edit will **not** take effect until that cache is invalidated/rebuilt. From the application root use the CLI matching the **actually installed website PHP runtime** (PHP 8.5 in the primary tested stack; PHP 8.4.1+ remains supported), **as the same unprivileged account used for PHP/LSAPI**, not as root:

   ```bash
   php artisan config:clear
   php artisan gateway:check
   ```

   If your deployment intentionally uses configuration caching, rebuild the cache under the same account using its established deployment procedure and verify actual HTTP health. A panel-only operator must use the host's supported unprivileged configuration-reload path; do **not** make `bootstrap/cache` world-writable or restart production services without authorization.
5. Verify the behavior on the **actual installed host** (for `SESSION_LIFETIME`, sign in and check idle expiry; for outbound limits, use authorized non-destructive checks). No source CI proves a production setting was applied.

Changing `APP_URL` changes OAuth issuer/client metadata/callback identity and requires a planned client/Target reapproval procedure. Changing `APP_KEY` or deleting/replacing signing keys can invalidate encrypted credentials, authorizations or sessions. Changing a TTL does **not** justify either action.

## Complete `.env.example` key reference

Values below are the defaults in the sample template, **not necessarily** the production values written by the web installer. “Seconds,” “minutes,” “bytes,” “rows” and “days” are deliberately distinguished. The repository source is authoritative for validation and effective limits. For SSH whole-file transfer, distinguish older **disabled-by-default published releases** from the current source **fresh-install explicit ON** template and **legacy absent-key OFF** runtime fallback; never infer the installed host setting from either.

### Application, locale and deployment

| Key | Sample default | Effect / operator note |
| --- | --- | --- |
| `APP_NAME` | `MCP Gateway` | Displayed application name; quote values with spaces |
| `APP_ENV` | `local` | Runtime environment; **production installer writes `production`** |
| `APP_KEY` | empty | Laravel encryption identity; generated on installation, **never rotate casually** |
| `APP_DEBUG` | `false` | Must remain disabled in production to avoid exposing detailed failures |
| `APP_URL` | `http://127.0.0.1:8000` | Canonical OAuth issuer/origin; must be stable HTTPS in production |
| `GATEWAY_RELAY_PROBE_URL` | `APP_URL` | HTTPS host and port for the authenticated TLS reachability check through imported Relays. Use a host you control that these routes can reach. The engine sends no application request or credentials to this host. |
| `APP_LOCALE` | `en` | Default Laravel locale |
| `APP_FALLBACK_LOCALE` | `en` | Fallback locale for missing translations |
| `APP_FAKER_LOCALE` | `en_US` | Fake-data locale for development/tests, not an operator-facing language selector |
| `APP_MAINTENANCE_DRIVER` | `file` | Storage for framework maintenance status; do not change during an updater transaction |

### Logging and database

| Key | Sample default | Effect / operator note |
| --- | --- | --- |
| `LOG_CHANNEL` | `daily` | Default application log channel |
| `LOG_STACK` | `daily` | Channels used when `LOG_CHANNEL=stack`; preserve bounded daily rotation |
| `LOG_DAILY_DAYS` | `14` days | Number of daily log files retained; plan disk capacity accordingly |
| `LOG_DEPRECATIONS_CHANNEL` | `null` | Deprecation warnings destination; `null` disables it |
| `LOG_LEVEL` | `info` | Minimum log severity; avoid verbose levels containing diagnostic metadata in production |
| `DB_CONNECTION` | `mariadb` | Supported primary DB driver, or MySQL per deployment docs |
| `DB_HOST` | `127.0.0.1` | Database host |
| `DB_PORT` | `3306` | Database TCP port |
| `DB_DATABASE` | `mcp_gateway` | Dedicated database name; changing it does not migrate existing data |
| `DB_USERNAME` | `mcp_gateway` | Dedicated database account, not root |
| `DB_PASSWORD` | empty | Database password, **secret**; installer asks for actual value |

### Web sign-in sessions and general runtime

| Key | Sample default | Effect / operator note |
| --- | --- | --- |
| `SESSION_DRIVER` | `file` | Storage for shared admin/user browser sessions; file-backed by default |
| `SESSION_LIFETIME` | `120` minutes | Browser-login **idle timeout**, shared by admin and ordinary users |
| `SESSION_EXPIRE_ON_CLOSE` | `false` | Browser-session cookie when `true`; not a role-specific or absolute TTL |
| `SESSION_ENCRYPT` | `true` | Encrypt session payloads; **keep true in production** |
| `SESSION_HTTP_ONLY` | `true` | HTTP-only session cookie, not readable by JavaScript; **keep true** |
| `SESSION_SAME_SITE` | `lax` | Browser cookie SameSite policy; not an OAuth token TTL |
| `SESSION_PATH` | `/` | Session-cookie path; default applies across Gateway URLs |
| `SESSION_DOMAIN` | `null` | Host-only domain default; changing domain can break session cookie delivery |
| `CACHE_STORE` | `file` | Default application cache backend; no Redis requirement |
| `QUEUE_CONNECTION` | `sync` | Jobs run synchronously by default; no queue worker required |
| `FILESYSTEM_DISK` | `local` | Default private Laravel filesystem disk; do not expose stored secrets publicly |
| `MAIL_MAILER` | `log` | Mail messages go to log rather than a real delivery provider by default |
| `MAIL_FROM_ADDRESS` | `gateway@example.invalid` | Sender address if email delivery is configured |
| `MAIL_FROM_NAME` | application name | Default email sender display name, derived from `APP_NAME` |

### Activity retention and MCP

| Key | Sample default | Effect / operator note |
| --- | --- | --- |
| `ACTIVITY_RETENTION_DAYS` | `30` days | Age-based activity-metadata retention; effective minimum 1 day |
| `ACTIVITY_MAX_ROWS` | `5000` rows | Target maximum after scheduled pruning; transient overage is possible. All still-retained authorized rows are pageable; this is not a read ceiling. |
| `ACTIVITY_PAGE_SIZE_MAX` | `100` rows | Maximum items per Activity page; clamped to 1–100 |
| `ACTIVITY_DIAGNOSTIC_CODE_MAX_BYTES` | `4096` bytes | Owner-configurable budget for retained original structured error codes; explicit truncation, minimum 128 bytes |
| `ACTIVITY_DIAGNOSTIC_MESSAGE_MAX_BYTES` | `65536` bytes | Owner-configurable budget for actual observed error messages; credential values selectively redacted, truncation marked, minimum 1024 bytes |
| `ACTIVITY_DIAGNOSTIC_DETAILS_MAX_BYTES` | `131072` bytes | Owner-configurable budget for original structured provider error details; keeps nonsecret paths/context, marks truncation, minimum 1024 bytes |
| `MCP_BOOTSTRAP_FIXTURE_ENABLED` | `false` | **Test fixture only**; never enable in production |
| `MCP_BOOTSTRAP_FIXTURE_TOKEN` | empty | Secret for test fixture; leave empty/disabled on production |
| `MCP_SESSION_TTL_SECONDS` | `3600` seconds | Legacy MCP session continuity; **not** login/OAuth lifetime |
| `MCP_CLIENT_CONNECT_TIMEOUT_SECONDS` | `2` seconds | Outbound MCP SDK connect timeout |
| `MCP_CLIENT_REQUEST_TIMEOUT_SECONDS` | `5` seconds | Outbound MCP SDK request timeout |
| `MCP_MAX_BODY_BYTES` | `1048576` bytes (1 MiB) | Gateway MCP request-body budget; not SSH whole-file transfer size |

Routine MCP evidence uses four fixed cache categories (discovery success, protocol rejection, bearer rejection and rate-limit response). The first distinct safe signature in each UTC hourly window may be retained, up to `max(1, floor(ACTIVITY_MAX_ROWS / (4 * 24 * 4)))` per category per hour (13 each at 5,000 rows, at most 52 per fixed hour). This reserves roughly one quarter of the configured row target per day for routine observations, not a limit on MCP requests. Reservations use the existing shared limiter cache with atomic locks and four physically non-expiring, bounded signature sets, not one cache key per input or hour. The logical hourly window is replaced only under its reservation lock; this avoids stale File Cache expiry reads deleting new-window reservations. Cache failure or contention omits routine evidence rather than blocking the operation or flooding the fallback log. Genuine server/Tool failures and authoritative operation evidence are not sampled by this policy. Scheduled age expiry is unchanged; row-count overflow prunes routine observations before individually correlated operational records.

The response header `X-Gateway-Diagnostic-State` describes sampled routine evidence: `retained` (at observation time), `omitted_routine_repeat`, `omitted_routine_budget`, `omitted_observation_unavailable` (cache/reservation unavailable), or `omitted_storage_unavailable` (Activity write failed; operational fallback attempted). An omitted reference does not alias another actor's event and is not evidence of a remote operation outcome. The existing correlation header, HTTP status and MCP/OAuth response bodies remain unchanged. A shared cache with working atomic locks is required to enforce the aggregate reservation across PHP workers; explicit cache reset, eviction or loss of shared coordination can reset the current window's reservation evidence. Normal hourly rollover does not delete a new-window reservation.

### Gateway OAuth client discovery, signing, tokens and HTTP bounds

| Key | Sample default | Effect / operator note |
| --- | --- | --- |
| `OAUTH_PRIVATE_KEY_PATH` | `storage/app/private/oauth/private.key` | Private **Gateway OAuth signing key**; secret outside `public/` |
| `OAUTH_PUBLIC_KEY_PATH` | `storage/app/private/oauth/public.key` | Gateway OAuth public verification key |
| `OAUTH_CLIENT_METADATA_CACHE_SECONDS` | `300` seconds | Cache life for approved remote client metadata |
| `OAUTH_REMOTE_CONNECT_TIMEOUT_SECONDS` | `2` seconds | Outbound OAuth metadata connection timeout |
| `OAUTH_REMOTE_REQUEST_TIMEOUT_SECONDS` | `5` seconds | Outbound OAuth metadata request timeout |
| `OAUTH_REMOTE_MAX_RESPONSE_BYTES` | `65536` bytes (64 KiB) | Maximum permitted remote OAuth metadata response |
| `OAUTH_REGISTERED_CLIENTS` | `{}` | JSON map of [pre-registered MCP clients](STANDARD-MCP-CLIENTS.md). Use a separate key per client and only digests of high-entropy secrets. |
| `OAUTH_DCR_REGISTRATION_ENABLED` | false | Opt-in **anonymous** DCR onboarding for ChatGPT, hosted Claude and configured providers; registration itself grants no user/Target access. Safeguards are **5 incoming registration requests/minute/source IP**, **15 successfully committed new registrations/hour Gateway-wide**, and **1024 unretired identities by default (Owner-adjustable separately)**. Only under capacity pressure may a new, positively never-authorized identity aged at least 24 hours be auto-retired; ever-authorized or unknown-history identities are protected. Owner-only explicit lifecycle commands remain separate. Disabling public registration does not revoke existing clients. |
| `OAUTH_DCR_PROVIDERS` | `[]` | JSON list of additional [DCR providers](OAUTH-CLIENT-REGISTRATION.md#hosted-claude-and-other-services). Each entry pins a name, one method and exact HTTPS redirects. Changes apply to new registrations only. |
| `OAUTH_CIMD_PROVIDERS` | `{}` | Additional [public CIMD profiles](OAUTH-CLIENT-REGISTRATION.md#public-cimd-for-hosted-claude-and-other-services) by local key. Hosted Claude is built in. |
| `OAUTH_CHATGPT_CIMD_ADVERTISE` | true | Offer CIMD globally on discovery to new connections, including Claude; false favors DCR when remote ChatGPT CIMD/JWKS unavailable, without revoking existing CIMD clients. |
| `OAUTH_AUTH_CODE_TTL_SECONDS` | `600` seconds | Short-lived one-time authorization code |
| `OAUTH_ACCESS_TOKEN_TTL_SECONDS` | `3600` seconds | Gateway-issued bearer token validity |
| `OAUTH_REFRESH_TOKEN_TTL_SECONDS` | 15552000 seconds (180 days) | New Gateway Refresh Token lifetime; each rotation issues a new token. Not an Access Token TTL. |
| `OAUTH_CLIENT_ASSERTION_MAX_SECONDS` | `300` seconds | Maximum supported client-assertion window |
| `OAUTH_REFRESH_RECOVERY_SECONDS` | `30` seconds | Narrow authenticated committed-refresh replay window; clamped to 5–60 |
| `OAUTH_REFRESH_RECOVERY_MAX_RECORDS` | `1000` records | Bound on replay records; clamped to 100–10000 |

The 15/hour DCR success quota and consent-history rules are **application safeguards, not adjustable `.env` budgets**. The active-client capacity is an independent, audited Owner operational setting (default 1024). Before enabling public DCR registration on a real host, verify a shared lock-capable cache across serving workers, consistent PHP worker versions, and matching actual `users.email` column vs `DB_COLLATION` comparison semantics; see [deployment abuse boundaries](DEPLOYMENT.md#admin-and-dcr-abuse-boundaries-source-implementation) and [OAuth client registration](OAUTH-CLIENT-REGISTRATION.md). Source documentation does not prove the installed configuration.

### Gateway ingress rate limits

| Key | Sample default | Effect / operator note |
| --- | --- | --- |
| `MCP_EDGE_RATE_LIMIT_BURST_PER_SECOND` | `120` req/s | Unauthenticated ingress burst per source IP |
| `MCP_EDGE_RATE_LIMIT_PER_MINUTE` | `1200` req/min | Unauthenticated ingress sustained budget per source IP |
| `MCP_PRINCIPAL_RATE_LIMIT_BURST_PER_SECOND` | `60` req/s | Authenticated ingress burst per OAuth client/user |
| `MCP_PRINCIPAL_RATE_LIMIT_PER_MINUTE` | `600` req/min | Authenticated ingress sustained budget per OAuth client/user |

Both the edge and authenticated-principal limit apply when relevant. Their effective minimum is 1; setting a value to zero does **not** disable the limiter. Tune only against evidence of actual legitimate load. These limits do not grant additional Target permissions.

### REST API and OpenAPI HTTP budgets

**OpenAPI timeout (seconds)** in Add or Edit Target sets the per-download request timeout for Generic REST and ArvanCloud. A blank field selects 60 seconds, including on upgrade. The REST root and each remote reference share one aggregate deadline, so each download has at most the time remaining. Connection setup still uses its connector's connect timeout, capped by the request and remaining deadline. The setting does not affect direct API calls or OAuth.

On a selected Relay, OpenAPI downloads can make up to three further attempts for transient connection or transfer failures, or HTTP 502/503/504 without a Retry-After header. Each attempt starts with a fresh response buffer and rechecks authorization, route and destination. The initial download and retries share the same deadline. No direct fallback or replay of ordinary API requests is introduced.

Fresh installations explicitly select the following independent time profiles.
Existing private environments are preserved during upgrades: an absent API
connect/request component continues to inherit the corresponding effective
WordPress operational setting; an absent REST operation component inherits
the Bridge deployment connect/request values (not the WordPress Admin
overrides). Absent aggregate duration continues to inherit Generic MCP's
operation duration. For legacy fallbacks, request is normalized to at least
connect, and aggregate to at least request. Explicit request must be at
least effective connect; an explicit aggregate can be shorter than request
and limits all requests in that operation. Values are positive representable
integer seconds. Configure both pairs and the aggregate explicitly to fully
detach from these historical dependencies; do not replace distinct effective
values with the example defaults unintentionally.

| Key | Fresh-install default | Effect / operator note |
| --- | --- | --- |
| `GATEWAY_API_CONNECT_TIMEOUT_SECONDS` | 2 | REST API (including reachability) and Arvan API/document connection budget |
| `GATEWAY_API_REQUEST_TIMEOUT_SECONDS` | 5 | Single REST API or Arvan API request budget |
| `GATEWAY_REST_OPERATION_CONNECT_TIMEOUT_SECONDS` | 2 | REST document graph and OAuth request connection budget |
| `GATEWAY_REST_OPERATION_REQUEST_TIMEOUT_SECONDS` | 5 | Per-request REST OAuth budget |
| `GATEWAY_REST_OPERATION_TIMEOUT_SECONDS` | 180 | Aggregate budget for an existing REST graph or OAuth acquisition sequence; not the lifetime of a user's interactive OAuth flow |

These time profiles do not change WordPress refresh-intent settlement,
Generic MCP HTTP or aggregate-only stdio budgets, signed-source policy or
response size budgets. Each HTTP dispatch still enforces the remaining
deadline and existing authorization, DNS/TLS and response integrity.

### Shared REST API and OpenAPI response budgets

These settings are reused by registered REST API connectors, starting with ArvanCloud (JSON, text/YAML, form and inline multipart request bodies). They bound in-memory response collection; the established `SafeHttpClient` absolute ceiling, TLS/public-IP policy, request deadlines, provider limits and host limits also apply. Neither setting grants access, locks an API version nor restricts the list of endpoint paths.

| Key | Sample default | Effect / operator note |
| --- | --- | --- |
| `GATEWAY_API_DOCUMENT_MAX_BYTES` | `2097152` bytes (2 MiB) | Maximum retrieved YAML/JSON OpenAPI description, also the existing aggregate decoded-document budget for Generic REST reference traversal, subject to the shared transport ceiling; qualify for actual provider descriptions |
| `GATEWAY_API_RESPONSE_MAX_BYTES` | `1048576` bytes (1 MiB) | Maximum single in-memory REST response for registered API Targets, subject to transport ceiling; large binary transfers require a separate streaming/transfer contract |
| `GATEWAY_API_QUERY_MAX_BYTES` | absent (no additional query ceiling) | Optional positive integer in encoded query bytes for ordinary API operations, including connector-supplied query authentication. Set only for an evidenced deployment/provider requirement. The MCP ingress and actual HTTP/client/provider limits still apply; no universal URL capacity is promised. |

Ordinary API operations have no additional fixed Gateway byte ceiling on the encoded dynamic request path. Registered base, probe, description, and OAuth endpoint validation remain separate. Ingress, HTTP transport, host, and provider limits still apply; a provider HTTP 414 is a downstream response, not a universal Gateway maximum. Discovery exposes the absence of a separate path ceiling as `encoded_path_max_bytes: null`. Diagnostic path display remains bounded and the existing path fingerprint supports reconciliation.

Catalog paging/filtering happens after reading the registered source and is not a substitute for source-document capacity. Local Arvan catalog search accepts Unicode text without a separate 255-character filter ceiling; ordinary request and document budgets still apply. Catalog root failures report safe size evidence rather than generic unavailability when a size boundary is known. Generic REST keeps usable definitions when references exceed the document budget, marks affected coverage/definitions incomplete, and exposes `reference_capacity` (distinct unavailable documents and the first observed failure). For `document_graph_budget_exhausted`, `limit_bytes` is the remaining decoded-document budget, not the maximum total API dataset size; `observed_bytes` is present only when known. At zero remaining bytes, no unnecessary reference fetch is made. A JSON document decoder failure retains its native parser code and actual depth boundary when observed under `error.diagnostics.representation_failure`. Generic REST reports `reference_decode` separately from byte capacity, with the count of distinct unavailable referenced documents and the first safe failure. Usable definitions, incomplete coverage and spec-assisted API non-dispatch evidence remain distinct; no document bytes or private reference URLs are added to diagnostics. REST separately reports protective document withholding and native parsed-document serialization failure. A root error retains safe stage and dispatch evidence; partial catalog results expose the distinct unavailable-document count and first failure in `reference_inspection`. Catalog and Activity callers receive the same protective-withholding reason for both credential overlap and incomplete inspection; the protected host log retains the first observed cause by diagnostic reference without matched material, credential identity, document bytes or matcher detail. Incomplete inspection does not establish credential absence. No change to decoder depth, authorized origins, transport resource limits, or credentials.

Catalog description projection preserves JSON and YAML map/list shape
(including empty objects and numeric object keys). JSON numbers whose native
numeric representation loses precision are returned as exact decimal token
strings in selected descriptive values; the corresponding
`definition_projection.representation.numeric_paths` identifies each such
value by a list of keys/indices relative to that operation. The
`document_representation.resolved_references.numeric_paths` paths are relative
to the returned reference map. Actual JSON strings are not marked as numbers.
Document-scoped numeric loss, duplicate-member omission and unavailable typed
projection are reported independently in `document_representation.root` and
counts for distinct loaded reference documents; they do not establish that
every selected definition is lossy. A native-only fallback retains existing
available data without claiming typed inspection completed. YAML restores map
shape through its native parser option and reports
`yaml_scalar_fidelity_unverified: true` for a root using that descriptive
parser, or the count of distinct such referenced documents. This includes
YAML documents without detected loss: the parser does not expose original
scalar tokens and may round decimals or represent large integers as strings.
`affected_documents` counts referenced documents with any representation
evidence, not necessarily confirmed scalar loss. Do not treat this marker
as a failed schema or an exact numeric path; use the provider's JSON
description when available and exact numeric metadata is required. Array-root
reference documents admitted through the native YAML parser are separately recognized as JSON
only by successful decoding within the existing JSON depth; their numeric
metadata uses the JSON source types while control values remain native.
If format inspection reaches that depth boundary, the available YAML shape
is retained with incomplete-inspection evidence. Exact JSON number-token
inspection is not a claim of exact YAML scalar parsing. Definition completeness
still means the existing definition/reference availability, not lossless
representation or provider authorization. Specification-assisted assembly uses
the existing native control representation. No new rejection, provider request,
credential forwarding, document byte budget or decoder-depth change is introduced by
description projection.

### Gateway-to-WP AI Bridge identity, OAuth and I/O

| Key | Sample default | Effect / operator note |
| --- | --- | --- |
| `BRIDGE_CLIENT_PRIVATE_KEY_PATH` | `storage/app/private/bridge-client/private.key` | Separate private Bridge OAuth-client key; do not reuse Gateway OAuth server key |
| `BRIDGE_CLIENT_PUBLIC_KEY_PATH` | `storage/app/private/bridge-client/public.key` | Public key for Gateway's Bridge client identity |
| `BRIDGE_CLIENT_ASSERTION_TTL_SECONDS` | `300` seconds | Gateway-to-Bridge client assertion validity |
| `BRIDGE_OAUTH_FLOW_TTL_SECONDS` | `600` seconds | WordPress Target authorization flow state lifetime |
| `BRIDGE_REMOTE_CONNECT_TIMEOUT_SECONDS` | `2` seconds | Outbound WP AI Bridge connection timeout |
| `BRIDGE_REMOTE_REQUEST_TIMEOUT_SECONDS` | `5` seconds | Outbound WP AI Bridge request timeout |
| `BRIDGE_REFRESH_TIMEOUT_SECONDS` | `0` | New WordPress refreshes only. Zero inherits request timeout. Positive values through 3600 seconds respect the connect timeout floor. Persisted per rotation. |
| `GATEWAY_HTTP_BUFFERED_MAX_BYTES` | `8388608` bytes (8 MiB) | Deployment-wide decoded body budget for ordinary buffered HTTP and native MCP responses. Effective per-operation budget is the smaller of this value and the requested operation budget. Tune against measured JSON shape, concurrent workers and PHP memory; independent of streamed files. Nonpositive values retain the default. |
| `BRIDGE_REMOTE_MAX_RESPONSE_BYTES` | `65536` bytes (64 KiB) | Bounded regular Bridge metadata/OAuth response size |
| `BRIDGE_REMOTE_READONLY_TOOL_MAX_RESPONSE_BYTES` | `262144` bytes (256 KiB) | Larger read-only Bridge MCP tool budget, still subject to the deployment-wide buffered budget |
| `CHATGPT_FILEPARAMS_ENABLED` | `false` (OFF, including absent key) | Native ChatGPT FileParams discovery for `target-file-input` and `wordpress-file-input` is deliberately parked. OFF omits both tools from MCP discovery/calls; only a separately approved future real-host acceptance should set TRUE. Does **not** affect standard MCP SFTP read/write, authorized SSH browser upload/download, authenticated SSH binary sidecar, or WordPress native Abilities. Refresh the ChatGPT connection/tool catalog after changing. |
| `CHATGPT_WP_FILE_MAX_BYTES` | `8388608` bytes (8 MiB) | Bounded WordPress-mode ChatGPT file-param private staging, operator-configured positive byte budget; **not** the ordinary JSON-response or SSH whole-file limit. Effective Bridge/provider/host limits may be stricter. |
| `CHATGPT_WP_FILE_MAX_SECONDS` | `120` seconds | End-to-end source file download **plus** WordPress private lease append/verify deadline; source-clamped to 1–120 s. This is an operator private environment setting, not yet an Admin override. |
| `CHATGPT_FILE_MAX_ACTIVE` | `4` requests | Global maximum concurrent signed-file transfers across eligible WordPress and SSH Targets; operator-configured (minimum fallback 1), enforced through a DB-serialized lease. |
| `CHATGPT_FILE_WP_MAX_ACTIVE` | `2` requests | WordPress FileParams mode maximum within the global active pool; operator-configured (minimum fallback 1). |
| `CHATGPT_FILE_SSH_MAX_ACTIVE` | `2` requests | SSH FileParams mode maximum within the global active pool; operator-configured (minimum fallback 1) and independently gated by optional SFTP whole-file mode. |
| `CHATGPT_FILE_MAX_RESERVED_BYTES` | `134217728` bytes (128 MiB) | Worst-case **combined local temp-spool reservation** for all active FileParams requests, operator-configured (existing minimum fallback 1 MiB; exact integer accounting). Size against real worker and temporary storage capacity; no automatic disk allocation or fixed 512 MiB maximum. WordPress HTTP uses a single caller-owned spill stream (no intermediate response copy) and reserves **1×** its full per-file max; SSH uses this same source spool plus a second SFTP verification spool, reserving **2×**. Linux FD-level regressions check both physical spill counts. Admission must occur before fetching any signed URL. This is not a limit on ordinary file endpoints or remote storage. |
| `BRIDGE_TIMING_ENABLED` | `false` | Opt-in, request-local WordPress operation timings in the existing scoped Activity/AI diagnostics; no new service, logging store or HTTP endpoint |
| `BRIDGE_TIMING_MINIMUM_MS` | `1500` ms | Only successful requests at/above this total Gateway handler time are retained; when enabled, downstream connector failures retain timing. Pre-dispatch rejections (unknown Target, invalid input, missing permission or paused Target) do not retain timing, preserving access-probe isolation. Clamped to 0–1,800,000 ms. Use `0` only during bounded testing. |

Timing diagnostics are limited to fixed numeric phase durations and observed request counts. They are available only through the existing authorized Activity and exact-correlation diagnostics lookup; they contain no URL, bearer, request/response body or user input. `mcp_initialize_ms`, `mcp_classification_ms`, `mcp_execute_ms`, `mcp_close_ms`, credential and authorization phases are measured within the Gateway process. `dns_policy_ms` includes public-IP/DNS validation, `http_transport_ms` includes transport time, and cURL TCP/TLS/first-byte components appear only when their respective milestones are actually observed (missing does **not** mean zero). A reused connection may have a measured first-byte wait but no new TCP/TLS setup; `curl_observed_calls` counts callbacks with usable milestone observations only. `outbound_calls` counts attempted transport dispatches, not confirmed provider receipt; first-byte wait includes request upload and protocol processing, not only provider CPU time. For catalog reads, `target_lookup_ms` also includes permission-scoped lookup. Per-phase, transport and cURL components overlap; **do not sum them together**. `total_ms` excludes inbound OAuth/MCP client transport and the final Activity database insert, so it is **not** end-to-end ChatGPT latency. Environment-level configuration is read at request startup; keep disabled unless troubleshooting is requested. Existing Activity retention and Target/client authorization continue to apply.

Remote timeout/response settings are **budgets**, not guarantees of response speed or permission to bypass DNS pinning, SSRF checks, TLS verification, host-key verification or OAuth permissions.

### Direct SSH whole-file, Job capture and verification bounds

| Key | Example / fresh-install behavior | Effect / operator note |
| --- | --- | --- |
| `SSH_FILE_TRANSFER_ENABLED` | `true` for **new installer/template**; `false` when absent | Authenticated SSH Direct whole-file browser/HTTPS exchange only. Existing private `.env` is preserved during updates. It enables the same SFTP backend that optional ChatGPT `target-file-input` SSH mode uses, but does not prove the ChatGPT host delivers a file. Real host, client, Target and resource admission remain required. |
| `SSH_FILE_TRANSFER_MAX_BYTES` | `8388608` bytes (8 MiB) | Default per-object whole-file size budget; bounded by exact SFTP offset representation (2^53−1 bytes), not a fixed 64 MiB allocation; independent of separately Owner-configured SFTP per-call windows (16 KiB defaults) and PHP/proxy caps |
| `SSH_FILE_TRANSFER_MAX_SECONDS` | `30` seconds | Synchronous whole-file deadline, clamped to 1–3600 s; independent of SSH Job lifetime, supported HTTP/PHP/proxy/client windows and the short signed-source fetch |
| `SSH_JOB_OUTPUT_CAPTURE_BYTES` | `1048576` bytes (1 MiB) per stream | Operator-managed positive byte budget for each newly admitted Job stdout/stderr. Persisted per Job, independent of output read windows, script input and regular files. Choose against remote filesystem capacity, concurrent Jobs and retention; maximum exact SFTP position is 2^53−1, not a promise of physical capacity. Invalid new-admission configuration is diagnosed without blocking existing Job recovery. |
| `SSH_SETUP_CONNECT_TIMEOUT_SECONDS` | `5` seconds | Standalone SSH Direct TCP or SOCKS CONNECT nominal budget; aggregate callers use their original remaining time |
| `SSH_SETUP_HANDSHAKE_TIMEOUT_SECONDS` | `8` seconds | Standalone SSH Direct SDK budget for KEX and, separately, login; not the selected exec duration or an additional aggregate-operation ceiling |
| `SSH_VERIFY_MAX_ATTEMPTS_PER_MINUTE` | `6` attempts/minute | SSH credential verification admission by Target; not a transfer throughput rate |
| `SSH_VERIFY_DECAY_SECONDS` | `60` seconds | SSH credential verification admission decay period |
| `SSH_VERIFY_LEASE_SECONDS` | `30` seconds | Existing base verification lease (20–120 s), plus the extra nominal setup allowance when configured above the legacy profile |
| `SSH_REVERSE_APPROVED_ROUTES` | empty (Reverse disabled) | Strict operator-managed JSON map from stable Target ID to unique NL loopback port and tunnel identity. Each selected Reverse route requires the appropriate Target permission and current-actor password confirmation; no general private-IP access or arbitrary loopback sockets. See [Reverse SSH runbook](REVERSE-SSH-OPERATOR.md). |

The two standalone SSH setup keys are positive, representable integer seconds; absent keys retain 5/8 seconds. They do not restrict inline/streamed SFTP or staged scripts: those already own one aggregate monotonic deadline and use its original remaining time for DNS, TCP/SOCKS, KEX, login and subsequent work. Ordinary SSH command time is still execution-only. Standalone native DNS and SDK setup waits are not a guaranteed strict whole-session wall-clock deadline. A larger standalone profile adds its positive nominal difference from the legacy 5+8+8 seconds to the existing Verification and SSH Batch lease allowances; new SSH Jobs preserve their original preparing, staging, dispatch and reconciliation margins, adding that difference for each independent standalone setup. Existing expiry/effect fences still apply. Each reservation owner validates its actual storage representation without applying that storage's limits to ordinary exec or aggregate SSH operations. New Jobs check the complete legal preparation/staging/final-renewal reservation envelope (including the existing runtime and reconciliation grace, and the latest still-live prior expirations) before creating an intent, and recheck actual transition and renewal expirations before effect admission. The MariaDB write session's timestamp conversion discovers its supported 2038/2106 range; MySQL's existing TIMESTAMP column range remains 2038 even when its timestamp conversion function supports later dates. Incompatible new Job admission is diagnosed without creating an intent; exact retained-request recovery still precedes new configuration validation. An unrepresentable Batch reservation settles only the selected child as blocked, with no dispatch attempt or substituted shorter lease, and advances the existing scheduling turn. Verification validates the actual FileStore ten-digit expiration and, for a directly selected database cache, the configured lock column's integer width; the Memcached long-lease protocol field also has its intrinsic representation. Other optional or custom cache implementations retain their own native acquisition behavior and need installed qualification. Inspect the diagnostic reference and adjust the selected setup/owner margin or use a suitably representable backend; no production schema change is performed. These settings are not permission to exceed host, SDK or backend capacity. Generic MCP native OpenSSH and HTTP budgets remain separate.

### V3 Target Batch resource policy (check installed release)

These seven keys are deliberately **commented** in the source `.env.example` and do not impose limits on the number of registered Targets or the total explicitly selected Batch items. In v3 source, the first three and both `WORKER_MAX_*` values supply **defaults** for five password-confirmed, version-checked, audited Owner controls under **Operational settings → Target Batch execution**. A blank control restores the effective source/.env default. `BATCH_LEASE_MARGIN_SECONDS` and `BATCH_SCHEDULER_LOCK_MINUTES` remain operator infrastructure tuning rather than an Admin convenience knob: changing crash/recovery timing needs separate technical review. The worker uses shared MariaDB admission locks and exact per-Target authorization; real effective concurrency depends on separately running CLI workers and measured CPU, RAM, DB, network and remote capacity. A default single scheduled worker is sequential.

| Key | Sample default | Effect / operator note |
| --- | --- | --- |
| `BATCH_MAX_PARALLELISM` | `4` concurrent children | Largest Owner-selectable concurrency value for an individual admitted Batch; no cap on selected Target count |
| `BATCH_GLOBAL_ACTIVE` | `4` concurrent children | Gateway-wide active child dispatch pool across all workers and Batches (independent Batches may share a Target) |
| `BATCH_USER_ACTIVE` | `2` concurrent children | Per-User dispatch capacity across all retained Batch records |
| `BATCH_LEASE_MARGIN_SECONDS` | `90` seconds | Safety margin added to an operation's native timeout before an unconfirmed dispatch becomes `outcome_unknown`; must cover slow transport cleanup |
| `BATCH_WORKER_MAX_CHILDREN` | `16` children per invocation | Default CLI work budget; zero-length queues finish early; `--once` claims at most one |
| `BATCH_WORKER_MAX_SECONDS` | `50` seconds | CLI invocation wall budget **between** children; an already-running native operation may exceed it and is not force-killed |
| `BATCH_SCHEDULER_LOCK_MINUTES` | `10` minutes | Expires stale Laravel scheduled-worker overlap locks instead of its default 24-hour retention; tune to actual maximum worker duration |

## Advanced settings (commented examples in the same complete template)

All keys below are present **commented** in `.env.example`; they are not active settings unless the operator deliberately selects and validates them. A comment's illustrative value is not evidence that a driver is ready on the installed host. Installed PHP extensions, storage tables, network permissions and user/client/Target access gates still apply. **No extra queue worker, Redis/Memcached daemon, external mail provider or non-MySQL database is required or promised by the supported basic Gateway profile.** The first-party source/configuration-consumer coverage guard prevents quietly losing a supported key, and records excluded unsupported adapter/template entries explicitly.

### Application identity, storage and database options

| Key | Source default / optional example | Effect / operator note |
| --- | --- | --- |
| `APP_PREVIOUS_KEYS` | empty | Prior application encryption keys during a *planned* rotation; values are **secrets**; never rotate `APP_KEY` as a routine configuration change |
| `APP_MAINTENANCE_STORE` | `database` | Laravel maintenance-store selection only when using a compatible maintenance driver; **do not change during an update/recovery** |
| `DB_URL` | unset | Optional connection URI; may override separate DB host/user/password values; a secret and recovery identity boundary |
| `DB_SOCKET` | empty | MySQL/MariaDB Unix socket, instead of default TCP when deliberately supported |
| `DB_CHARSET` | `utf8mb4` | MySQL/MariaDB connection character set; requires compatible database schema |
| `DB_COLLATION` | `utf8mb4_unicode_ci` | MySQL/MariaDB connection collation; avoid unplanned cross-DB differences |
| `MYSQL_ATTR_SSL_CA` | unset | CA file for PDO MySQL/MariaDB SSL; verify a protected local CA path and actual server TLS |
| `DB_FOREIGN_KEYS` | `true` | SQLite foreign-key enforcement only; SQLite is not the documented production MariaDB/MySQL deployment profile |

### Cache and optional database-backed queue configuration

| Key | Source default / optional example | Effect / operator note |
| --- | --- | --- |
| `CACHE_PREFIX` | derived from `APP_NAME` | Prefix for shared cache stores; do not collide with another installation |
| `CACHE_STORAGE_DISK` | unset | Disk for optional Laravel `storage` cache driver; keep private; baseline `CACHE_STORE=file` unchanged |
| `CACHE_STORAGE_PATH` | `framework/cache/data` | Relative path for optional storage cache driver, not a public upload directory |
| `DB_CACHE_CONNECTION` | unset | Database connection for optional cache table; schema must exist |
| `DB_CACHE_TABLE` | `cache` | Cache table for optional database cache driver |
| `DB_CACHE_LOCK_CONNECTION` | unset | DB connection for cache locks when database cache is selected |
| `DB_CACHE_LOCK_TABLE` | unset (example `cache_locks`) | Cache-lock table; ensure matching migration before enabling DB cache/locks |
| `DB_QUEUE_CONNECTION` | unset | Optional database-backed queue connection; **sync remains the supported zero-worker baseline** |
| `DB_QUEUE_TABLE` | `jobs` | Database queue table, requires schema/worker readiness when deliberately selected |
| `DB_QUEUE` | `default` | Queue name for optional DB queue, not a Gateway remote Target/Job ID |
| `DB_QUEUE_RETRY_AFTER` | `90` seconds | Reserved-job retry delay for optional DB queue; never an SSH Job no-replay override |
| `QUEUE_FAILED_DRIVER` | `database-uuids` | Laravel failed-queue-job store; not Gateway's retained SSH Job journal |

### Session and trusted-proxy controls

| Key | Source default / optional example | Effect / operator note |
| --- | --- | --- |
| `SESSION_SECURE_COOKIE` | derived from production environment | **HTTPS-only browser cookie on production.** Unset in the local HTTP template; HTTPS web installer explicitly writes `true`. Do not set `false` in production. |
| `SESSION_COOKIE` | derived from `APP_NAME` | Override shared session cookie name; changing it logs users out and may break SSO/browser continuity |
| `GATEWAY_TRUSTED_PROXIES` | unset (trust none) | Explicit trusted reverse-proxy IPv4/IPv6 addresses, max 64; never wildcard. Configure only for verified proxy topology. |
| `SESSION_CONNECTION` | unset | Optional DB session connection; only with matching session store/migrations |
| `SESSION_STORE` | unset | Optional cache-backed session store; test login, CSRF, logout and availability |
| `SESSION_TABLE` | `sessions` | Database session table when database storage is deliberately enabled |
| `SESSION_PARTITIONED_COOKIE` | `false` | Partitioned browser cookie policy; requires evaluated HTTPS/SameSite embedding context; not a generic OAuth fix |

### Logging and outbound mail adapters

| Key | Source default / optional example | Effect / operator note |
| --- | --- | --- |
| `LOG_DEPRECATIONS_TRACE` | `false` | Adds trace to Laravel deprecation logs; may reveal sensitive metadata; avoid on production |
| `LOG_PAPERTRAIL_HANDLER` | `SyslogUdpHandler` | Advanced Monolog handler class for optional Papertrail channel; never load untrusted class names |
| `LOG_SLACK_EMOJI` | `:boom:` | Slack logging channel emoji, not Gateway notifications or connector capability |
| `LOG_SLACK_USERNAME` | defaults to `APP_NAME` | Name for optional Slack error logging |
| `LOG_SLACK_WEBHOOK_URL` | unset | **Secret** optional Slack log webhook; outgoing log export needs deliberate data/security review |
| `LOG_STDERR_FORMATTER` | unset | Optional Monolog stderr formatter class; avoid arbitrary class loading |
| `LOG_SYSLOG_FACILITY` | `LOG_USER` (numeric `8`) | Syslog facility when its channel is selected; ensure system logging isolation |
| `PAPERTRAIL_URL` | unset | Papertrail log host; third-party data egress only after explicit approval |
| `PAPERTRAIL_PORT` | unset | Papertrail log port; confirm transport/TLS policy before external logging |
| `MAIL_EHLO_DOMAIN` | derived from `APP_URL` host | SMTP EHLO domain when `MAIL_MAILER=smtp`; not OAuth origin |
| `MAIL_HOST` | `127.0.0.1` | SMTP host, only when optional mailer deliberately configured |
| `MAIL_LOG_CHANNEL` | unset | Log-channel name when `MAIL_MAILER=log`; avoid sensitive mail bodies in logs |
| `MAIL_PASSWORD` | unset | **Secret** SMTP password, never commit actual credential |
| `MAIL_PORT` | `2525` | SMTP port when outbound mail is enabled |
| `MAIL_SCHEME` | unset | SMTP scheme (e.g. STARTTLS/TLS option) subject to actual mail transport support |
| `MAIL_SENDMAIL_PATH` | `/usr/sbin/sendmail -bs -i` | Local binary invocation for optional sendmail mailer; validate installed binary |
| `MAIL_URL` | unset | Optional SMTP connection URL; may include **secrets** and override separate mailer settings |
| `MAIL_USERNAME` | unset | SMTP login account; not Gateway user identity |

### Dependency-gated cache/Redis transports (not enabled by default)

The ordinary Gateway profile requires **no Redis, Memcached, external queue worker or cache daemon**. These first-party Laravel configuration inputs are real, but selecting a driver requires compatible installed extension/driver, privately provisioned service, resource bounds, deploy rollback and tests. Examples never enable them on their own.

| Key | Source default / optional example | Effect / operator note |
| --- | --- | --- |
| `MEMCACHED_HOST` | `127.0.0.1` | Optional Memcached server; requires supported extension/server and private network binding |
| `MEMCACHED_PORT` | `11211` | Optional Memcached port |
| `MEMCACHED_PERSISTENT_ID` | unset | Memcached persistent connection identity |
| `MEMCACHED_USERNAME` | unset | Optional Memcached SASL username |
| `MEMCACHED_PASSWORD` | unset | **Secret** Memcached SASL password |
| `REDIS_CLIENT` | `phpredis` | Redis client; requires appropriate installed extension/driver |
| `REDIS_URL` | unset | Redis connection URL, may carry **secrets** |
| `REDIS_HOST` | `127.0.0.1` | Redis endpoint; do not expose unauthenticated Redis over public networks |
| `REDIS_PORT` | `6379` | Redis connection port |
| `REDIS_USERNAME` | unset | Redis ACL username where configured |
| `REDIS_PASSWORD` | unset | **Secret** Redis authentication |
| `REDIS_DB` | `0` | Default Redis logical DB index |
| `REDIS_CACHE_DB` | `1` | Separate cache Redis DB index |
| `REDIS_PREFIX` | derived from `APP_NAME` | Key prefix to isolate installations |
| `REDIS_PERSISTENT` | `false` | Persistent Redis PHP connections; review worker behavior before enabling |
| `REDIS_CLUSTER` | `redis` | Redis clustering strategy when explicitly configured |
| `REDIS_MAX_RETRIES` | `3` | Client reconnect/command retry bound; do not use to retry effectful Gateway Target operations |
| `REDIS_BACKOFF_ALGORITHM` | `decorrelated_jitter` | Redis client connection retry backoff policy, not SSH Job replay |
| `REDIS_BACKOFF_BASE` | `100` milliseconds | Base Redis retry backoff duration |
| `REDIS_BACKOFF_CAP` | `1000` milliseconds | Maximum Redis retry backoff duration |
| `REDIS_CACHE_CONNECTION` | `cache` | Redis connection name for cache store |
| `REDIS_CACHE_LOCK_CONNECTION` | `default` | Redis connection name for cache locks |
| `REDIS_QUEUE_CONNECTION` | `default` | Redis connection for optional queue; no Gateway queue worker is mandatory |
| `REDIS_QUEUE` | `default` | Name of optional Redis queue |
| `REDIS_QUEUE_RETRY_AFTER` | `90` seconds | Queue reservation retry interval; not Gateway remote-action retry permission |

### One-time legacy maintenance and disposable-test switches

| Key | Source default / optional example | Effect / operator note |
| --- | --- | --- |
| `MCP_GATEWAY_RECOVERY_TEST_LOOPBACK` | unset | **Disposable APP_ENV=testing only:** guarded local loopback HTTP override in recovery CLI tests; never set on any installed operator/production host. |

Unsupported framework scaffold entries (e.g. AWS/SQS/Beanstalkd/DynamoDB/Postmark/Resend/Slack-bot adapters and arbitrary auth-driver replacement) are **not** shipped Gateway capabilities; they are intentionally absent from the template, even where Laravel's example config references them. The first-party source inventory guard documents and checks these explicit exclusions. Do not install extra dependencies, enable arbitrary external services or change `AUTH_MODEL` to make the template appear complete.

For values managed in **Owner → Operational settings** use the existing audited
database-backed Owner control, **not** an invented `.env` key. In particular,
`ssh_job_max_script_kib` defaults to **16 KiB** and may be set to **16–512 KiB** after the existing script-budget migration and `2026_10_19_010000_expand_ssh_resource_limits.php` have been safely applied. Other distinct Owner-operational controls:

| Setting | Default | Owner range | Meaning |
| --- | ---: | ---: | --- |
| `ssh_command_timeout_seconds` | 15 s | 15–600 s | Selected native SSH exec-phase or staged synchronous script whole-operation timeout; actual supported host/HTTP/MCP path must be qualified |
| `ssh_command_operations_per_minute` | 30 | 1–4,294,967,295 | Shared 60-second per-Target logical Command admission; internal Script/Job control stages share one unit per invocation; independent of SFTP, login verification and active Job budgets |
| `ssh_file_operations_per_minute` | 30 | 1–4,294,967,295 | Shared 60-second per-Target logical SFTP admission across inline, whole-file and other operations using the SFTP runtime; Patch, Script and Job compound stages share one unit per invocation |
| `ssh_command_max_kib` | 8 KiB | 8–512 KiB | Raw UTF-8 native command or staged synchronous script input bytes |
| `ssh_command_stdout_kib` | 16 KiB | 16–512 KiB | Captured command stdout before discarding further output |
| `ssh_command_stderr_kib` | 8 KiB | 8–512 KiB | Captured command stderr before discarding further output |
| `ssh_job_max_script_kib` | 16 KiB | 16–512 KiB | Entire staged Job script bytes; internal verified SFTP chunks stay bounded |
| `ssh_job_output_window_kib` | 16 KiB | 16–512 KiB | Per-call Job spool read; total per-stream capture is independently set by the Job admission snapshot of `SSH_JOB_OUTPUT_CAPTURE_BYTES` |
| `ssh_file_read_window_kib` | 16 KiB | 16–512 KiB | Per-call ordinary SFTP read |
| `ssh_file_write_window_kib` | 16 KiB | 16–512 KiB | Per-call ordinary SFTP decoded write (Base64 expands over the wire) |
| `ssh_file_list_name_kib` | 16 KiB | 16–512 KiB | Maximum aggregate UTF-8 names per SFTP directory page; each page retains at most 100 entries and has a signed continuation cursor |
| `wp_ability_input_kib` | 1024 KiB (1 MiB) | 16–4096 KiB | Byte budget of the JSON-encoded input to one WordPress Ability; the complete JSON-RPC request must separately fit Bridge, Gateway, proxy and client limits |
| `dcr_registration_capacity` | 1024 clients | 16–65536 clients | Maximum active/unretired OAuth DCR identities; 15 successful registrations/hour, public enablement and safe reclamation policy are unchanged |

Controls use the existing versioned operational-settings record and typed audit. The two SSH operation-rate values use its existing JSON override column; no schema migration is needed. The unsigned INT audit representation sets their upper bound; it is not a throughput promise. Existing windows and counters are retained on settings changes; each new admission atomically reserves against the current effective budget without holding the counter lock throughout remote I/O. Independent operations may overlap; SFTP replacement coordination is separate. A rate rejection includes the observed remaining seconds when known, not a fixed new wait. Other controls may use nullable typed columns. All unaffected effective defaults are preserved. The wider columns accept values that were not representable by prior `unsignedTinyInteger` schema. A rollback that would truncate or discard Owner settings **fails closed**; reset non-legacy settings and lower incompatible values through the authorized Admin first. The settings service applies any nonempty delta of registered setting keys under the current revision lock. Omitted settings remain unchanged; an explicit blank resets that override. No release-specific form layouts or field counts are required.

A 512 KiB decoded/raw Tool input is not a 512 KiB JSON HTTP request. For example, a 512 KiB binary SFTP write becomes **699,052 Base64 characters**, before JSON-RPC metadata. The default `MCP_MAX_BODY_BYTES` is 1 MiB **of the entire incoming request**; UTF-8 string escaping and other fields can exceed it despite a valid raw byte budget. The MCP SDK may also duplicate returned arrays as textual and structured content, so two simultaneously large captured command streams can exceed a client's result limit. For PHP clients, use canonical JSON encoding with `JSON_UNESCAPED_SLASHES` for Base64 (or reduce the window); default slash-escaping can nearly double its HTTP size. The source tests cover bounded representative bodies, not all possible client encodings. Measure/qualify the real host and client path; use smaller windows or the detached Job/whole-file route when appropriate.

These values do not replace `SSH_FILE_TRANSFER_MAX_BYTES`, internal stream/chunk budgets, server HTTP body ceilings, PHP worker execution time, reverse-proxy/CDN or MCP client deadlines. Selected SSH command deadlines up to 600 seconds and whole-file deadlines up to 3600 seconds are **not** proof that every deployed hop supports them. Never increase WordPress/OAuth deadlines to compensate; validate the installed chain or use retained Jobs. New settings do not retroactively change identities, permissions, or retained Jobs.

### Generic MCP downstream operation budgets

Registered Generic MCP Targets use their own configurable budget, independent of the WordPress connector:

| Key | Source default / optional example | Effect / operator note |
| --- | --- | --- |
| `GATEWAY_MCP_CONNECT_TIMEOUT_SECONDS` | 5 | Connection timeout (seconds), applied consistently to direct and relayed native SSH-backed MCP; the existing overall operation deadline still governs |
| `GATEWAY_MCP_REQUEST_TIMEOUT_SECONDS` | 120 | Per-request timeout (seconds) |
| `GATEWAY_MCP_OPERATION_TIMEOUT_SECONDS` | 180 | Entire synchronous discovery/operation budget (seconds) |
| `GATEWAY_MCP_RESPONSE_MAX_BYTES` | 8388608 | Decoded response budget, subject to existing shared transport capacity |
| `GATEWAY_MCP_OPENSSH_BINARY` | /usr/bin/ssh | Optional absolute executable path for private MCP transports only |

These are runtime capacity budgets, not restrictions on tool names or provider operations. See [Generic MCP connector](GENERIC-MCP-CONNECTOR.md).

## Operational cautions

- **Identity:** `APP_URL`, `APP_KEY`, OAuth/Bridge key paths, and browser cookie security are identity/access boundaries, not routine performance knobs. The configured key paths must remain separate, private and stable through upgrades.
- **Persistence:** activity pruning is scheduled, not synchronous; log retention is separate from Activity retention. File-backed sessions, cache and MCP state require private writable `storage/`.
- **Recovery:** the authenticated browser updater and Owner-local recovery have a separate private state machine. Do not modify updater continuation/journal state or mistake its fixed 30-minute continuation for an administrator login TTL; follow [Deployment](DEPLOYMENT.md). An updater **code backup is not a database backup**.
- **Versions:** `.env.example` is a development template, not evidence of the settings active on the actual server. Published GitHub Release, installed runtime, and a source prerelease candidate are different identities. A release does not auto-update your site.
- **Support:** provide installed version, sanitized symptoms, timestamps/timezone, and safe correlation IDs. Never provide raw `.env`, tokens, passwords, private keys, database backups, full authorization headers, or user/Target secrets.

Related: [README](../README.md), [Deployment and upgrade](DEPLOYMENT.md), [Client profile runbook](CLIENT-PROFILE-RUNBOOK.md), [Whole-file exchange](WHOLE-FILE-EXCHANGE.md).
