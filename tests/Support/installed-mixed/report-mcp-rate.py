"""Summarize only fixture-derived admission receipts, without raw request data."""
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    rows = sorted((json.loads(line) for line in source), key=lambda row: row["started_at_ms"])
rejections = []
for row in rows:
    if row.get("reason") not in ("mcp_edge_rate_limited", "mcp_principal_rate_limited"):
        continue
    # Include legitimate traffic before this observed refusal, not payloads.
    recent = [
        {key: event[key] for key in ("started_at_ms", "observed_at_ms", "rpc_method", "http_status", "profile", "fixture_actor", "correlation_id")}
        for event in rows
        if row["started_at_ms"] - 60_000 <= event["started_at_ms"] <= row["started_at_ms"]
        and (row["reason"] == "mcp_edge_rate_limited"
             or (event["profile"], event["fixture_actor"]) == (row["profile"], row["fixture_actor"]))
    ]
    rejections.append({"rejection": row, "preceding_window_request_count": len(recent), "recent_sequence": recent[-12:]})
print(json.dumps({"observed_mcp_requests": len(rows), "ingress_rejections": rejections}, indent=2))
