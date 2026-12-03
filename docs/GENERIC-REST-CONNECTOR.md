# Generic REST API connector

This document describes the source-level Generic REST contract. Release, installed-provider, native MCP-client and browser acceptance are separate evidence; see [the current integration program](https://github.com/AChWorks/mcp-gateway/issues/371).

## Register and authorize a Target

1. In **Targets → Add Target → Generic REST API**, choose a stable Target identity, the exact public HTTPS API base and authentication mode. The registered base, not a document's servers list, determines the destination. Direct and existing HTTP-capable Connection Relay routes are supported.
2. Choose no authentication, Bearer, Basic, or provider-defined API key in a header, query parameter or cookie. Additional static bindings can be combined. Credentials belong to this Target; replacements are write-only and stored encrypted. A destination or authentication change invalidates the previous binding.
3. For OAuth, select personal OAuth or client credentials and save the Target. Open its **OAuth provider settings**. Review discovered metadata for the explicit issuer, or configure the actual provider endpoints and client registration manually. Enter the provider's scopes and optional resource indicator. Authorization Code uses PKCE; the account owner uses the issuer-bound callback and **Your connection**. Service credentials belong to the Target and acquire a token independently of personal accounts. Tokens refresh or are reacquired when necessary; an API operation is not automatically replayed after a challenge. Personal disconnect uses the shared lifecycle including advertised revocation; service disconnect removes the local profile and grant, not a guaranteed upstream revocation.
4. Grant the existing role/user/client/Target access independently. REST permissions are inspect, read (GET/HEAD/OPTIONS), write (POST/PUT/PATCH), destructive (DELETE), and unclassified (other methods). Actual business effects remain provider-owned, including effects of nominally read-only methods. Registration is not permission, catalog metadata is not permission, and a saved credential is not proof of access.
5. **Check HTTPS endpoint** sends HEAD without the API credential. An optional configured known safe GET can verify target-owned authentication; personal OAuth uses the account-specific test. These observations are separate from stored configuration, Pause and live operation results.

## Discover and execute

Use the existing capability discovery/detail tools with a selected Target. If OpenAPI is unavailable, an independently authorized direct request is still possible. One stable MCP tool, rest-api-request, covers compatible operations without registering a tool for every path.

Example direct arguments (illustrative; replace with real authorized values):

    {"target_id":"my-api","method":"GET","path":"/items","query_pairs":[{"name":"tag","value":"a"},{"name":"tag","value":"b"}],"accept":"application/json"}

For specification-assisted serialization, select the exact catalog path template and pass parameters grouped by location (path/query/header/cookie). Alternatively supply explicit relative paths and wire parameters. Use one body representation: body_json, body_text, body_base64, form_fields/form_pairs, or multipart form_fields/form_files. Specify the provider content type where required. Authentication slots and transport framing headers cannot be replaced by request arguments. The shared HTTP transport enforces destination, DNS/TLS, redirects, current authorization and response budgets. It does not implement arbitrary host proxying or large-object streaming.

The response distinguishes upstream HTTP status, data format (JSON, text, base64, empty or unavailable/redacted), projection completeness and operation outcome. Credential echoes in JSON are removed at the affected value or property when safely separable; other data is preserved and the projection is marked incomplete. If safe separation cannot be established, the body is withheld. An uncertain mutation requires reconciliation before retry. A rejected OAuth service token observed during an authenticated verification is invalidated without replaying the request; a later explicit operation can acquire a fresh token. Correlated Activity diagnostics retain appropriate evidence, not request credentials or full payloads.

## Optional OpenAPI documents

Select a registered HTTPS URL, upload a single JSON/YAML description, or upload a ZIP of descriptions with an explicit or unambiguous root (ZIP requires the PHP ZIP extension). Bundles are read in memory; files are not extracted into the server filesystem. Separate document credentials, when configured, are bound to the registered document origin. API credentials are not forwarded to document servers, and document credentials are not forwarded to other reference origins.

The catalog supports Swagger/OpenAPI path discovery, operation overrides, common parameter styles and collection formats, media/security/server metadata and local/relative/external JSON Pointer references. OpenAPI 3.2 additionalOperations are represented as method entries. Explicitly configured HTTPS origins allow external references. Reference traversal is demand-driven, bounded by the existing aggregate description size and operation time budget; cycles and unavailable or unsupported schema scopes are reported rather than silently represented as complete. This is not a complete JSON Schema evaluator, automatic SDK generator, or implementation of every OpenAPI serialization style. Use explicit wire values for unsupported cases.

## Private endpoints

The existing private MCP HTTP forward is bound to one exact enrolled MCP endpoint and its SSH parent, not to a REST API base and variable relative paths. A private REST connector would need explicit SSH-parent enrollment and a route contract that verifies the fixed base and each derived path while preserving parent/credential/pause/route checks. The lower-level SSH forwarding lifecycle is reusable, but enabling private destinations by relaxing public HTTPS egress or reusing the MCP-specific route unchanged is not sound. Private REST is not enabled in this source contract.
