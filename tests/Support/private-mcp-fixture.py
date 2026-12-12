#!/usr/bin/env python3
"""Disposable local MCP peer: exact argv, request-only modern and legacy wire."""
import http.server
import json
import os
import socketserver
import sys
import time


# Only the disposable test peer uses this independent, append-only event
# ledger. No argument, credential, or response bytes are recorded.
events = next((arg.split("=", 1)[1] for arg in sys.argv[2:] if arg.startswith("--events=")), None)


def note(event):
    if events:
        with open(events, "a", encoding="ascii") as ledger:
            ledger.write(event + "\n")


def reply(message, legacy=False):
    method = message.get("method")
    if "id" not in message:
        return None
    base = {"jsonrpc": "2.0", "id": message["id"]}
    if method == "server/discover":
        if legacy:
            return {**base, "error": {"code": -32601, "message": "Method not found"}}
        result = {"supportedVersions": ["2026-07-28"], "capabilities": {"tools": {}}}
    elif method == "initialize":
        result = {"protocolVersion": "2025-11-25", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "private-fixture", "version": "1"}}
    elif method == "tools/list":
        note("catalog")
        names = ["fixture.echo"]
        if events:
            names += ["fixture.error", "fixture.lose_ack", "fixture.wait", "fixture.fidelity", "fixture.rpc_error"]
        result = {"tools": [{"name": name, "inputSchema": {"type": "object"}} for name in names]}
    elif method == "tools/call":
        name = message["params"]["name"]
        note("effect")
        if events and name == "fixture.lose_ack":
            # The effect is durable before the acknowledgement is lost.
            # Stdio only; never terminate the shared HTTP fixture.
            if sys.argv[1] not in ("tcp", "unix"):
                sys.stderr.write("Permission denied by fixture application\n")
                sys.stderr.flush()
                sys.exit(17)
            return None
        if events and name == "fixture.wait":
            time.sleep(12)
        if events and name == "fixture.error":
            result = {"isError": True, "content": [
                {"type": "text", "text": text}
                for text in message["params"]["arguments"]["texts"]]}
        elif events and name == "fixture.fidelity":
            result = {"content": [], "structuredContent": {"quantity": 9223372036854775809,
                      "emptyObject": {}, "emptyList": [], "overflow": 10 ** 400,
                      "text": "line\n" * 1_000_000, "ordinary": 42}}
        elif events and name == "fixture.rpc_error":
            return {**base, "error": {"code": -32000, "message": "Provider error",
                    "data": {"quantity": 9223372036854775809, "ordinary": 42,
                             "echo": message["params"]["arguments"]["echo"]}}}
        else:
            result = {"content": [], "structuredContent": {"arguments": message["params"]["arguments"],
                      "argv": sys.argv[2:], "cwd": os.getcwd()}}
    else:
        return {**base, "error": {"code": -32601, "message": "Method not found"}}
    if not legacy:
        result = {"resultType": "complete", "cacheScope": "private", "ttlMs": 0, **result}
    return {**base, "result": result}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        # The routed fixture accepts only the byte-exact registered query.
        # Omitting or rebuilding the query cannot succeed via the plain path.
        if self.path not in ("/mcp", "/bearer", "/routed-mcp?tenant=a%2fb&tag=one&tag=two"):
            self.send_error(404)
            return
        if self.path == "/bearer" and self.headers.get("Authorization") != "Bearer private-fixture-token":
            self.send_error(401)
            return
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        response = reply(message)
        if response is None:
            self.close_connection = True
            return
        body = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            # Client's deadline may expire after the counted effect.
            pass

    def log_message(self, fmt, *args):
        pass


if sys.argv[1] == "tcp":
    with http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[2])), Handler) as server:
        server.serve_forever()
elif sys.argv[1] == "unix":
    class UnixServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
        daemon_threads = True

    with UnixServer(sys.argv[2], Handler) as server:
        os.chmod(sys.argv[2], 0o600)  # only the authenticated fixture OS user
        server.serve_forever()
elif sys.argv[1] == "permission-exit":
    # Looks like connection diagnostics, but is ordinary remote stderr.
    sys.stderr.write("Permission denied\nHost key verification failed.\nsubsystem request failed on channel 0\n")
    sys.stderr.flush()
    sys.exit(13)
else:
    for line in sys.stdin:
        message = json.loads(line)
        # Exercise independent stderr drainage, not a total stderr quota.
        if message.get("method") == "tools/list" and "--noisy" in sys.argv[2:]:
            sys.stderr.write("fixture stderr diagnostic\n" * 50000)
            sys.stderr.flush()
        response = reply(message, sys.argv[1] == "legacy")
        if response is not None:
            print(json.dumps(response), flush=True)
