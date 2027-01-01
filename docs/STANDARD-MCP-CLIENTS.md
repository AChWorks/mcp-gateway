# Connecting a standard remote MCP client

Use one Streamable HTTP endpoint at the canonical HTTPS `/mcp`. Prefer [MCP OAuth pre-registration](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) with authorization code, PKCE S256 and resource binding. Operator-approved callbacks avoid remote metadata fetches, open redirects and anonymous enrollment. For hosted services, [opt-in dynamic registration](OAUTH-CLIENT-REGISTRATION.md) supports approved HTTPS callbacks.

| Client | Connection method | Vendor end-to-end |
| --- | --- | --- |
| [Claude Code](https://code.claude.com/docs/en/mcp) | Preconfigured OAuth credentials with fixed callback port, or Authorization header | Unverified |
| [Claude web](https://support.claude.com/en/articles/11176164-use-connectors-to-extend-claude-s-capabilities) | [Public CIMD](OAUTH-CLIENT-REGISTRATION.md#public-cimd-for-hosted-claude-and-other-services) by default or [DCR](OAUTH-CLIENT-REGISTRATION.md#hosted-claude-and-other-services) with S256 PKCE | Unverified |
| [Gemini CLI](https://geminicli.com/docs/tools/mcp-server/) | httpUrl plus Authorization header. Check OAuth support per version | Unverified |
| [Freebuff Desktop](https://freebuff.com/) | Custom server and optional Bearer field observed in #438. No OAuth assumption | Unverified |
| Other clients | Match capabilities below. A model name alone says nothing about its host application's MCP support | Per client |

The [interoperability tests](https://github.com/AChWorks/mcp-gateway/pull/439) cover OAuth and personal tokens with synthetic clients. These are inbound connections. A local stdio-only client needs its own transport bridge. Clients that require unrestricted DCR, omit the resource indicator or cannot send credentials may need client-side changes.

## Personal Bearer access

Use this option only for a trusted client without native OAuth. In **Connection information → Personal MCP tokens**, enter a recognizable client name, select **Expires in** (3 hours, 1, 3 or 7 days, 1, 3 or 6 months, 1 year or **Never**) and confirm with your current password. Durations start at issuance in UTC. Calendar months and years use the last valid day if needed. **Never** skips automatic expiry, so revoke the token when the client no longer needs it. Copy the token immediately. Match the displayed reference when replacing tokens with the same name. Paste the raw value in a Bearer field or set `Authorization: Bearer <value>`. Never put it in a URL or check a client configuration containing it into Git.

Each personal token uses the account's live AI access and Target permissions and can perform writes if you can. Use a dedicated least-privilege account for narrower access. The 47-character token starts with `mcp_`. Only its SHA-256 digest is stored alongside the label, expiry and grant metadata. The displayed reference cannot be used as a credential. There is no refresh token. Create a replacement before expiry, verify it with `targets-list`, then expand the old entry and revoke it with your password. Revocation affects that token alone. Owner revocation of the shared personal grant affects all personal tokens for that user. Disabling AI access blocks use while disabled. Revoke compromised tokens permanently.

## Pre-register an OAuth application

1. Confirm that the client supports Streamable HTTP, exact MCP resource, S256, and a configurable client ID. Obtain its exact callback from a trusted source. Use HTTPS, or a fixed local port on 127.0.0.1, [::1] or localhost for native clients. Reject shared or untrusted callback destinations. No wildcard or remote metadata fetch is needed.
2. Add a unique entry to the single-line map in the private Gateway .env. Avoid duplicate JSON keys. The key is a lowercase slug starting with a letter, up to 40 characters including digits, underscores and hyphens. The profile and client ID are both `app_` followed by that key.

```dotenv
OAUTH_REGISTERED_CLIENTS='{"desktop":{"name":"Desktop","method":"none","redirect_uris":["http://127.0.0.1:4183/callback"]}}'
```

Use `none` for public clients. This still requires sign-in, explicit consent, PKCE and a valid access token. For a confidential client select `client_secret_post` or `client_secret_basic` and add `secret_sha256` with the lowercase hexadecimal SHA-256 digest of a random secret (generate at least 32 random bytes with a password manager). Hash the exact encoded text given to the client. Basic uses the HTTP header alone for credentials. Never send a secret to a public client.

3. Refresh deployed configuration and run the existing lifecycle commands as the Gateway operator.

```sh
php artisan config:clear
php artisan gateway:oauth-client-profile register app_desktop --confirm
php artisan gateway:oauth-client-profile check
```

4. Configure the client with the ID above and the canonical MCP URL. Request scope `mcp`, the exact resource at authorization and token exchange (including refresh), and the registered callback. Complete login and consent. Verify tools/list, targets-list and an out-of-scope denial before use. Retain only the newest rotating refresh token. ChatGPT-specific retry recovery does not apply.
5. To withdraw access run `php artisan gateway:oauth-client-profile disable app_desktop --confirm` before removing the entry or changing ownership. Use a new key for a different application. Verify revocation and profile health. Restore the verified database, configuration and application backup together for a migration rollback.
