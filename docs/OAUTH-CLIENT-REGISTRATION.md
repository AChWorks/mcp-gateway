# OAuth client registration: CIMD and DCR

**Purpose:** Inbound MCP OAuth registration and ChatGPT recovery. This does not change WordPress/Target OAuth, Agent access, or Gateway tool permissions. The current GitHub source/release and installed host are distinct; this guide does not authorize production changes.

## Parallel client strategies

Both modes share the exact Gateway resource, OAuth authorization-code + PKCE S256, human sign-in and consent, authorization store, token issuance, refresh rotation, permission checks, and token revocation. They differ **only in how the OAuth application identifies and authenticates itself**.

| Method | Identity and discovery | Token and revocation authentication | Remote metadata dependency |
| --- | --- | --- | --- |
| Public CIMD | Built-in Claude or operator-registered service | Public `none` with S256 PKCE | Consent on cache miss |
| ChatGPT CIMD | Fixed ChatGPT metadata URL and stable profile | RSA/RS256 private_key_jwt with exact audience, expiry, key ID and anti-replay; published JWKS | Required on cache miss and key rotation |
| DCR | Public, bounded registration endpoint; fresh durable immutable client and profile | Public `none` or per-client `client_secret_post` (one-way digest), fixed by provider | None for subsequent token exchanges |

Every DCR registration gets its own client ID and profile key. Only confidential registrations receive a secret. No new registration inherits existing CIMD permissions, access, refresh tokens or Target access. Existing CIMD connections remain valid when their original metadata/JWKS and token state are valid.

DCR registration permits only approved HTTPS callbacks from a single provider, authorization_code and refresh_token grants, and fixed server-side client labeling. The callback must match exactly on consent and exchange. Untrusted client-provided names are not trusted as display identity. Runtime access to Gateway data still requires a separately granted Gateway user's AI access and consent.

Public registration is explicitly opt-in and **does not require a logged-in Gateway administrator or an approved OAuth consent**. The initial DCR registration and issuance of the client ID happen *before* the human Login/Consent flow; registration alone never grants MCP/Target access. This is required for the automatic DCR handshake and is not evidence of an authorized connection.

Registration has three distinct defenses: **5 incoming requests/minute/IP** (including invalid requests); **15 successful new registrations/hour across the whole Gateway**, under the serialized MariaDB admission lock (invalid metadata does not consume this global success quota); and a **1024-unretired-client ceiling by default**. Global success quota returns HTTP 429 with Retry-After, while full capacity without reclaimable slots returns 503. Existing DCR clients and refresh traffic are not subject to *new registration* admission limits.

At the current effective client-capacity boundary, a new registration attempts **bounded automatic retirement of the oldest never-authorized DCR clients at least 24 hours old** (up to eight per admission). Only registrations **created after the reviewed authorization-history migration** are eligible: they start with positive proof of no previous consent. A successful consent atomically writes a durable `ever_authorized_at` marker on the DCR identity and permanently clears automatic-retirement eligibility while holding the profile/DCR locks. This witness survives revocation and deletion of a Gateway user (even if its grants cascade-delete). Existing registrations from before the migration are **unknown-history** by default and are never automatically retired, including when no grant row remains; existing positive grant history is backfilled as authorized. The reclamation path also rechecks remaining grant rows and the marker under locks to reject stale candidates. Each retired client stays permanently disabled and its identity/secret digest/history remain stored; nothing is deleted. **Every DCR client that ever gained consent is excluded, even if its grant or user was later removed.** New clients that have not completed consent and are younger than 24 hours are retained; a user who leaves a DCR flow unfinished beyond that grace and encounters real capacity pressure may need to start a fresh registration. This is capacity-pressure recovery, **not** an unconditional expiry timer.

Owner → Operational settings exposes `dcr_registration_capacity` (default **1024**, allowed **16–65536 active clients**). This is a distinct audited database setting, not an `.env` key. Changes take effect for new public registrations under the existing serialized admission lock; current clients are not disabled when the limit is lowered. The per-IP throttle, 15/hour committed-success budget, never-authorized 24-hour retirement guard, callback and consent restrictions, and public ON/OFF switch do not change.

Keeping anonymous registration permanently open still lets an adversary consume the public hourly allowance, consume database tombstone space over time, or temporarily exhaust capacity; a public RFC-compliant DCR endpoint cannot prove the registering party owns a Gateway account. Keep registration closed outside planned onboarding where practical; monitor registrations and apply host/edge ingress protections. Previously registered clients remain usable after registration closes. Never relax cryptographic checks to bypass a metadata outage.

## Configuration

| Key | New-install default | Meaning |
| --- | --- | --- |
| OAUTH_DCR_REGISTRATION_ENABLED | false | Include and enable the registration endpoint for approved DCR providers when true |
| OAUTH_DCR_PROVIDERS | `[]` | Additional services as a single-line JSON list |
| OAUTH_CIMD_PROVIDERS | `{}` | Additional approved public client documents and callbacks |
| OAUTH_CHATGPT_CIMD_ADVERTISE | true | Global discovery flag for CIMD. False hides CIMD from discovery without revoking profiles. |
| OAUTH_ACCESS_TOKEN_TTL_SECONDS | 3600 | One-hour short-lived bearer token |
| OAUTH_REFRESH_TOKEN_TTL_SECONDS | 15552000 | 180-day rotating refresh token **new issuance** lifetime |

The existing private installed .env **is not automatically rewritten** by an update. Changes to these values do not extend old tokens retroactively. Each successful refresh rotation issues a new refresh token whose expiry is relative to that issuance time, so ordinary continued use renews authorization without forcing repeat consent. A connection unused beyond the effective refresh expiration still must reauthorize. The 180-day refresh lifetime does not turn the bearer Access Token into a six-month credential.

## Public CIMD for hosted Claude and other services

Sign in to Gateway in the same browser. In [Claude](https://claude.com/docs/connectors/building/authentication), add the canonical HTTPS `/mcp` endpoint and keep **Claude's OAuth client (CIMD)**. Click **Connect** and verify **Claude (CIMD)**, the account, the resource and the callback before approving. Verify `tools/list` and an authorized `targets-list` call. An existing DCR connection retains its own identity and grants.

The upgrade adds one durable `cimd_claude` profile for `https://claude.ai/oauth/mcp-oauth-client-metadata` and the exact callback `https://claude.ai/api/mcp/auth_callback`. The profile is available even with DCR closed. It grants no user or Target access before consent. This public flow uses S256 PKCE and `token_endpoint_auth_method=none`. Enterprise managed authentication with a confidential client and ES256 assertions is a distinct flow outside this profile. ChatGPT keeps its existing signing-key verification.

To add another public client, review the provider and its HTTPS callbacks, then set the deployment variable as a single line. Use a unique lowercase key and a stable HTTPS metadata URL with a path. Keep credentials out of URLs. Refresh cached configuration according to the deployment procedure.

```dotenv
OAUTH_CIMD_PROVIDERS='{"example":{"name":"Example","client_id":"https://agent.example.org/client.json","redirect_uris":["https://agent.example.org/oauth/return"]}}'
```

Register the new profile explicitly and verify readiness as the application operator.

```bash
php artisan gateway:oauth-client-profile register cimd_example --confirm
php artisan gateway:oauth-client-profile check
```

A public client ID identifies a profile. The application name comes from local configuration. On consent display and submission, the Gateway checks the exact callback against both configuration and the [metadata document](https://modelcontextprotocol.io/specification/latest/basic/authorization/client-registration). Only reviewed profiles are fetched, with public-address validation, TLS, no redirects, and the configured OAuth time and byte limits. The JSON must provide the exact client ID, a nonempty client name, redirect URIs and a compatible public authentication method. The singular method must be `none` when present. A declared `token_endpoint_auth_methods_supported` list must include `none`. Omitting both fields defaults to `none` under [CIMD section 5](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document-03#section-5). Shared secrets and `private_key_jwt` declarations cannot use this public profile. Temporary retrieval errors return 503. Invalid documents and client or callback mismatches return `invalid_client` without redirecting. Only validated callback lists are cached. Token refresh, bearer use and revocation do not fetch this document.

Disable a profile before removing its configuration, for example `php artisan gateway:oauth-client-profile disable cimd_example --confirm`. Use the same command with `cimd_claude` to disable hosted Claude CIMD. Re-enabling requires fresh consent. Back up code, database, storage, keys and configuration together before upgrading and restore the matching snapshot for rollback.

## Hosted Claude and other services

### Optional DCR onboarding

Set `OAUTH_DCR_REGISTRATION_ENABLED=true` for onboarding. This also enables the hosted Claude callback on upgraded installations that already have DCR turned on. ChatGPT keeps both existing callback forms and requires `client_secret_post`. The [hosted Claude client](https://claude.com/docs/connectors/building/authentication) uses `https://claude.ai/api/mcp/auth_callback` with `none`. A public client ID is an identifier. Code exchange requires S256 PKCE, login, user consent and the exact MCP resource. Refresh rotates tokens. Only ChatGPT uses bounded refresh retry recovery.

1. In Claude add the canonical HTTPS `/mcp` URL as a custom connector. Choose **OAuth → Automatic registration (DCR)** explicitly. Choose this only when you intend to create a separate DCR identity.
2. Sign in to the Gateway panel in the same browser before clicking **Connect**. Verify **Claude (DCR)** on the consent screen. Confirm the expected account and permissions. Verify `tools/list`, a scoped `targets-list` call and refresh. Claude Code loopback clients use [pre-registration](STANDARD-MCP-CLIENTS.md) separately.
3. For another service, obtain its exact dedicated callback and token authentication method from a trusted source. Add one entry per service in the private environment. For example:

```dotenv
OAUTH_DCR_PROVIDERS='[{"name":"Example","method":"none","redirect_uris":["https://client.example.org/oauth/callback"]},{"name":"Console","method":"client_secret_post","redirect_uris":["https://console.example.org/mcp/return"]}]'
```

Use unique names and HTTPS callbacks without wildcards, credentials or fragments. Avoid shared callback handlers or URLs that forward to user-selected destinations. Keep all redirects in one request under the same provider. Each registration retains only the requested subset. The server assigns the consent label independently of `client_name`. For DCR, send the configured method explicitly. When absent, Gateway uses the provider's method. Other supported methods such as Basic use pre-registration.

Refresh configuration as the application operator and run `php artisan gateway:oauth-client-profile check`. Invalid configuration blocks new registrations. Review bounded rejection reasons in the application log with the correlation ID, without recording request bodies. Removing an entry or closing DCR only stops new enrollment. Discovery retains the public method while a public registration remains active. A 503 during token revocation means the grant may still be active. Restore the verification key or upstream identity service and retry. Revoke grants and disable the specific profiles to withdraw existing access. Before a version rollback, restore a matching pre-upgrade snapshot including the database. Old binaries do not recognize `dcr_public` profiles.

## Safe recovery when OpenAI CIMD/JWKS returns 404

1. Verify and retain the installed release identity. Preserve and back up the private .env, APP_KEY, signing keys, database and existing grants. Apply only a separately independently-reviewed release through the existing updater. The additive DCR migration must succeed before any registration can run.
2. After deployment, edit only these keys in the private installed .env:

   ~~~dotenv
   OAUTH_DCR_REGISTRATION_ENABLED=true
   OAUTH_CHATGPT_CIMD_ADVERTISE=false
   OAUTH_REFRESH_TOKEN_TTL_SECONDS=15552000
   ~~~

   Reload the existing PHP/Laravel configuration and run the documented Gateway health/preflight check as the application user; never reveal secrets in tickets or chat.
3. Read-only verify OAuth authorization-server metadata advertises a canonical HTTPS registration_endpoint, code_challenge_methods_supported including S256, **both** token and revocation endpoint auth methods including client_secret_post and private_key_jwt, and client_id_metadata_document_supported set false. RSA RS256 signing remains advertised for private_key_jwt; protected resource issuer/resource must not change.
4. In the ChatGPT custom-plugin creation flow, **create a new connection and explicitly choose DCR**. The previous CIMD connection cannot be repaired just by clicking Reconnect or swapping identities. Do not paste registration secrets anywhere; ChatGPT stores the returned client secret for that exact connection.
5. Complete Gateway account login/AI access consent. Verify tool discovery, an authorized read-only MCP call, then a fresh token refresh through the DCR client. Correlate any failure with the Gateway Activity correlation ID. Distinguish real ChatGPT client behavior from mocked automated test results.
6. After the DCR client is registered, closing public registration (setting OAUTH_DCR_REGISTRATION_ENABLED=false) **does not invalidate** that existing client or its refresh tokens. CIMD advertising can be restored later without migrating identities.

## Client lifecycle, permissions and rollback

- Admin → AI clients shows configured profiles and **50 DCR client profiles per page** (newest first); filter by the exact profile key to locate older entries. The read-only gateway:oauth-client-profile list command also reports registered DCR profiles. Neither view shows plaintext secrets.
- `gateway:oauth-client-profile disable EXACT_DCR_PROFILE_KEY --confirm` invalidates prior grants through the stored generation. Disabled DCR identities cannot be re-enabled. The client needs a **new registration** to reconnect.
- At capacity, **automatic retirement applies only to never-authorized registrations older than 24 hours**; it does not delete records, retire ever-authorized identities or replace the following explicit Owner procedure. To retire a truly unused client not eligible for the automatic no-consent path, or to reclaim a slot manually, use the security-reviewed steps below:
  1. Run `gateway:oauth-client-profile list` as the authorized application operator. Locate the exact immutable `dcr_...` **profile key**, distinguish it from the client ID, and verify the client is no longer needed.
  2. Run `gateway:oauth-client-profile disable EXACT_DCR_PROFILE_KEY --confirm`. This invalidates its profile generation and is not reversible for DCR.
  3. In **Admin -> AI clients**, filter by that profile key; if any consent remains unrevoked, revoke each separately with Owner password confirmation. Do not delete OAuth code/refresh/access/recovery records manually.
  4. Run `gateway:oauth-client-profile retire EXACT_DCR_PROFILE_KEY --confirm`. The command refuses if the profile is not disabled, any authorization remains unrevoked or identity is inconsistent. The same MariaDB anchor lock serializes public registration with retirement.
  5. Repeat `gateway:oauth-client-profile list` and verify the status `retired (permanent)`. The original client ID, secret verifier, generation, revoked grants and token/recovery histories remain stored; only `retired_at` changes. The configured **unretired** occupancy falls by one. A new registration creates a new random ID/profile/secret. Never recycle a retired identity.
- Pending OAuth consent is also serialized against disable/retirement: approval takes the current durable profile row lock (and the corresponding DCR registration lock), then rechecks exact client identity, method, generation, disabled status and the DCR retirement tombstone before persisting a grant. A pre-retirement consent page cannot create an unrevoked historical grant after the Owner retires that client. It fails closed as invalid_client rather than surfacing a generic server error.
- Authorization codes, access tokens, refresh tokens and recovery responses are FK-bound to a parent authorization. Once the client profile is disabled and all its authorizations are revoked, these credentials cannot be used, even if historical rows have not expired. Retirement retains those histories and does not bypass the generation fence. Automatic or manual capacity recovery does not relax the per-IP/global admission quotas or open registration when `OAUTH_DCR_REGISTRATION_ENABLED=false`.
- Individual Gateway user authorization revocation remains independent of client-profile revocation; do not disable every client to remove a single user's consent.
- Existing CIMD private_key_jwt verification, client profile IDs, user grants and tokens are unchanged. Separate profiles cannot exchange each other's codes or refresh tokens.
- The authorization-history migration adds two durable columns and a bounded reclamation index. Rolling it back while any DCR registration exists is **deliberately refused**: dropping the witness could make previously authorized clients vulnerable to automatic retirement after their users/grants are removed. Do not downgrade code below this schema while retaining active DCR registrations; use an approved forward repair instead.
- A code rollback to a build lacking DCR requires disabling live DCR clients, and would render their connections unusable. Do not drop the oauth_dcr_clients table while any DCR client remains in use; losing durable registration rows is a stateful migration, not disposable data.
- Existing one-time authenticated lost-response refresh recovery is preserved for both CIMD and DCR clients with exact client/authorization/resource/scope binding, limited to the bounded recovery window and replay count.
- Distinguish deterministic unit/feature correctness from *live* CIMD upstream compatibility. The read-only `gateway:oauth-client-check --refresh` reports sanitized upstream HTTP 404/503 when known or classifies transport failure without echoing raw URLs/bodies; the separate failing upstream canary remains visible. Do not fabricate metadata/JWKS or claim production restoration based only on tests.

References: https://developers.openai.com/plugins/build/auth and RFC 7591 https://www.rfc-editor.org/rfc/rfc7591 . The current ChatGPT plugin configuration and transport choices require an actual client-side acceptance test.
