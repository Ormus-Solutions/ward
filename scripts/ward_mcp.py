#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read-only Ward MCP adapter. Run separately with a single project observer credential."""

import argparse
import http.client
import json
import os
import re
import secrets
import stat
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations


def private(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as file:
        st = os.fstat(file.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077 or st.st_size > 4096:
            raise ValueError("Expected a private, operator-owned credential file")
        return file.read()


def make_server(token, port):
    server = FastMCP(
        "Ward",
        instructions="Report stale collection and sample data. Check evidence in Ward. Times are Unix seconds.",
        stateless_http=True,
        json_response=True,
        max_request_body_size=16384,
        log_level="ERROR",
    )
    hints = ToolAnnotations(readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False)

    def ask(data):
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            client.request(
                "POST",
                "/api/brief",
                json.dumps(data),
                headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"},
            )
            response = client.getresponse()
            if response.status == 200:
                return json.loads(response.read())
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            client.close()
        raise ValueError("Ward unavailable or access denied. Check your project grant.")

    @server.tool(annotations=hints)
    def ward_inbox() -> dict[str, Any]:
        """Show open case totals and up to 20 cases, unacknowledged first. Empty results do not prove coverage."""
        return ask({})

    @server.tool(annotations=hints)
    def ward_case(case_id: int) -> dict[str, Any]:
        """Check a Ward case number for current revision, signal, event count, review status and proof."""
        return ask({"id": case_id})

    return server


def bridge(server, port, key):
    # One gateway key and observer per process. Never forward an incoming bearer token to Ward.
    from starlette.responses import Response

    app = server.streamable_http_app()

    async def guarded(scope, receive, send):
        if scope["type"] == "lifespan":
            return await app(scope, receive, send)
        if scope["type"] != "http":
            return await send({"type": "websocket.close", "code": 1008})
        headers = scope["headers"]

        def values(name):
            return [v for k, v in headers if k == name]

        auth = values(b"authorization")
        if values(b"host") != [f"127.0.0.1:{port}".encode()] or values(b"origin") or scope["path"] != "/mcp":
            return await Response(status_code=403)(scope, receive, send)
        if len(auth) != 1 or not secrets.compare_digest(auth[0], b"Bearer " + key):
            return await Response(status_code=401)(scope, receive, send)
        scope = {**scope, "headers": [(k, v) for k, v in headers if k != b"authorization"]}
        return await app(scope, receive, send)

    return guarded


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--credential", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8746, help="Ward API on loopback")
    parser.add_argument("--http", type=int, help="Optional loopback MCP port, requires --gateway-key")
    parser.add_argument("--gateway-key", type=Path)
    args = parser.parse_args()
    token = json.loads(private(args.credential))["token"]
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        parser.error("Invalid credential")
    server = make_server(token, args.port)
    if args.http is None and args.gateway_key is None:
        return server.run(transport="stdio")
    if not args.gateway_key or not args.http or not 1024 <= args.http <= 65535 or args.port == args.http:
        parser.error("Use a separate HTTP port and a gateway key file")
    import uvicorn

    key = private(args.gateway_key).strip()
    if not re.fullmatch(rb"[a-f0-9]{64}", key):
        parser.error("Use a random 32-byte gateway key encoded as lowercase hex")
    uvicorn.run(
        bridge(server, args.http, key),
        host="127.0.0.1",
        port=args.http,
        access_log=False,
        proxy_headers=False,
        log_level="error",
        ws="none",
    )


if __name__ == "__main__":
    main()
