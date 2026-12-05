# Documentation guide

This index helps contributors and operators find the **appropriate maintained reference** without repeating its content. **Start in [README](../README.md)** for first installation, connecting a Target or an MCP client. Use this map only when you need a detailed technical or operating reference; most readers need just one linked document.

## Product and engineering contracts

| Need | Read |
| --- | --- |
| Product purpose, supported operating principles, boundaries and enduring acceptance | [Master Specification](MASTER-SPEC.md) |
| Actual code layers, request paths, trust boundaries and extension seams | [Architecture](ARCHITECTURE.md) |
| Stable Target identity, connector registry/lifecycle and authorization rules | [Target and connector foundation](TARGET-CONNECTOR-FOUNDATION.md) |
| New provider/Target adapter integration and conformance | [Connector integration guide](CONNECTOR-INTEGRATION-GUIDE.md) |
| Registered ArvanCloud Machine User REST/OpenAPI Targets, authorization and request limits | [ArvanCloud API connector](ARVANCLOUD-API-CONNECTOR.md) |
| Registered Generic MCP Targets: public HTTPS, private SSH, personal OAuth | [Generic MCP connector](GENERIC-MCP-CONNECTOR.md) |
| Registered generic REST APIs, static/personal/service credentials and optional OpenAPI | [Generic REST connector](GENERIC-REST-CONNECTOR.md) |
| Shared outbound MCP wire profiles, Generic MCP and WordPress negotiation | [Outbound MCP transport](OUTBOUND-MCP-TRANSPORT.md) |
| Result completeness, independently typed limits, file integrity and outcome uncertainty | [Remote I/O contract](REMOTE-IO-CONTRACT.md) |
| SSH trust, OS execution, Jobs and SFTP | [Direct SSH connector](DIRECT-SSH-CONNECTOR.md) |
| v3 SSH diagnostics and conditional patch/verification contracts | [SSH operator capabilities](SSH-OPERATOR-CAPABILITIES.md) |
| Optional shared OpenSSH intermediary for SSH/SFTP and WordPress | [Connection Relays](CONNECTION-RELAYS.md) |
| Inbound-blocked SSH Target host setup and one-command enrollment | [Managed Reverse SSH](REVERSE-SSH-MANAGED.md) |
| Existing manually operator-managed reverse forwarding | [Manual Reverse SSH](REVERSE-SSH-OPERATOR.md) |
| Authenticated SSH whole-file binary protocol and safety | [Whole-file exchange](WHOLE-FILE-EXCHANGE.md) |
| OAuth client-profile identity and recovery | [Client-profile runbook](CLIENT-PROFILE-RUNBOOK.md) |
| ChatGPT CIMD, opt-in DCR client registration and safe OAuth recovery | [OAuth client registration](OAUTH-CLIENT-REGISTRATION.md) |

## Running and maintaining Gateway

| Need | Read |
| --- | --- |
| Production installation, backup, update and incident recovery | [Deployment](DEPLOYMENT.md) |
| Supported environment settings and safe changes | [Configuration](CONFIGURATION.md) |
| Local development, tests and release-quality validation | [Development](DEVELOPMENT.md) |
| Reproducible disposable, installed WordPress/SSH integration tests | [Installed mixed acceptance runner](INSTALLED-MIXED-WP-SSH-ACCEPTANCE.md) |
| Shared Admin accessibility and visual rules | [Admin UI quality](ADMIN-UI-QUALITY.md) |
| Owner-managed users, groups, Target access and bulk selection/review | [Admin access workflows](ADMIN-ACCESS-WORKFLOWS.md) |
| Recover WordPress connection/revocation uncertainty | [Target disconnect recovery](TARGET-DISCONNECT-RECOVERY.md) |
| Permission-authorized local removal of an unreachable Target | [Offline Target removal](OFFLINE-TARGET-REMOVAL.md) |


Legacy v1→v2 migration procedures remain in the [immutable v2.7.3 documentation](https://github.com/AChWorks/mcp-gateway/blob/v2.7.3/docs/TARGET-TRANSITION-RUNBOOK.md). They do not apply to v3.

## Authority and maintenance

- **Product intent** lives only in the Master Specification; **technical structure** in Architecture; **specific protocols, authorization and operations** in the appropriate specialist contract or runbook. Do not copy large requirement sections between them.
- **Implementation** is established by source code at the actual selected Git revision and its relevant tests; **unresolved acceptance and work** by open GitHub Issues; **candidate changes** by PRs and exact commit checks; **published artifacts** by releases; **installed behavior** by real host evidence. Do not maintain parallel dated status documents.
- A one-off release candidate, completed test diary or previous decision does not need another Markdown archive. Use Git/PR/Issue history and release evidence when provenance is genuinely relevant.
- New documents require a distinct reader and reusable task that an existing document cannot reasonably serve. A reference should direct the reader to a useful **contract or procedure**, not to proof that some unrelated milestone once happened.

Related systems own their own application/provider behavior; their repositories and controls do not become part of Gateway's writable scope just because the connectors interact with them.
