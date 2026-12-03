#!/usr/bin/env python3
"""Disposable local MCP peer: exact argv, request-only modern and legacy wire."""
import http.server
import json
import os
import socketserver
import sys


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
        result = {"tools": [{"name": "fixture.echo", "inputSchema": {"type": "object"}}]}
    elif method == "tools/call":
        result = {"content": [], "structuredContent": {"arguments": message["params"]["arguments"],
                  "argv": sys.argv[2:], "cwd": os.getcwd()}}
    else:
        return {**base, "error": {"code": -32601, "message": "Method not found"}}
    if not legacy:
        result = {"resultType": "complete", "cacheScope": "private", "ttlMs": 0, **result}
    return {**base, "result": result}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path not in ("/mcp", "/bearer"):
            self.send_error(404)
            return
        if self.path == "/bearer" and self.headers.get("Authorization") != "Bearer private-fixture-token":
            self.send_error(401)
            return
        message = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        response = reply(message)
        body = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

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
