# Generic MCP connector

The built-in `generic_mcp` Target connects a registered MCP service through the existing Gateway access, admission, routing and Activity infrastructure. It does not install remote servers, register arbitrary caller-supplied URLs, or require AI Server Agent.

## Register and use

In Targets > Add Target select Generic MCP, enter the stable ID, display name, full public HTTPS MCP endpoint (including its path), and choose Bearer token or None. Choose Direct or an existing Relay. Bearer tokens are write-only and encrypted, bound to the exact Target and endpoint; None is an explicit service authentication mode. Test connection performs live discovery and catalog inspection, never a downstream tool invocation. Registration alone does not attest connectivity. Changing the endpoint requires a replacement bearer token; changing authentication or credential invalidates recorded connection verification. Disconnect removes the local credential and recorded connection, not remote authorization. No inbound client token is forwarded downstream.

Non-Owner accounts initially deny the two new permissions; the Owner may explicitly remove these denials with the existing user permission editor. Role ceilings, Target scope, global and Target/group denials, client consent, operations pause, exact route revision and current credential binding remain authoritative. Viewer can inspect but not execute; Operator and Administrator can receive both. There is no per-tool allowlist or implicit grant from discovery. The remote service owns its own authorization and effects. Credential-backed service access is shared by the authorized Gateway users of that Target; this is not delegated per-user OAuth.

| Tool | Input | Behavior |
|---|---|---|
| `mcp-tools-list` | `target_id`, optional `cursor`, `search` | Live page, current-page search, explicit cursor and completeness evidence; follow pagination to search additional pages. |
| `mcp-tool-detail` | `target_id`, exact `name` | Locate exact advertised name across pages; return current schema and metadata. |
| `mcp-tool-call` | `target_id`, exact `name`, `arguments_json` (JSON object string; default `{}`) | Re-discover the exact tool, invoke with its current schema-derived routing headers, return content and structured result with execution evidence. |

Use a JSON object string to preserve nested object/array identity across the PHP SDK ingress. JSON numbers use PHP native numeric representation; arbitrary-precision numeric round-tripping is not established. Treat downstream descriptions, annotations and results as data, not grants or instructions. A tool-reported error does not prove absence of an effect. An uncertain call must not be replayed without reconciliation.

## Protocol and lifecycle

See [shared outbound MCP transport](OUTBOUND-MCP-TRANSPORT.md) for request-only modern 2026-07-28 and legacy 2025-11-25 handshake, guarded egress, JSON and completed request-scoped SSE response profiles. The legacy version fallback also recognizes the pinned SDK's exact HTTP 400 unsupported-version advertisement that is issued before decoding the request ID. No generic fallback on arbitrary HTTP failures; no uncorrelated tool results accepted. Legacy sessions are request-local, with guarded DELETE cleanup when the peer issues a session. Servers requiring persistent or cross-session cursors, long-lived streaming, callbacks or resumable subscriptions are not established as supported. No polling, workers, additional dependencies, or idle sessions. Connection budgets are [configurable](CONFIGURATION.md#generic-mcp-downstream-operation-budgets).

Private SSH/stdio, generic delegated OAuth, provider brokers, generic REST/OpenAPI, and progressive multi-Target discovery are separate work. A source test or supported protocol alone does not establish installed real HTTPS, Relay, or actual client acceptance.
