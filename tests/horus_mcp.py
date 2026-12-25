# SPDX-License-Identifier: GPL-2.0-only
"""Black-box checks for optional Ward MCP transports using only synthetic data."""

import asyncio
import json
import os
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import httpx
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.client.streamable_http import streamable_http_client


def port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return str(sock.getsockname()[1])


@contextmanager
def service(cmd, env, address):
    with subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL) as proc:
        try:
            for _ in range(160):
                with socket.socket() as sock:
                    if sock.connect_ex(("127.0.0.1", int(address))) == 0:
                        break
                if proc.poll() is not None:
                    raise RuntimeError("Service exited during startup")
                time.sleep(0.05)
            else:
                raise TimeoutError("Service startup failed")
            yield
        finally:
            proc.terminate()


async def check(read, write, revoke=None):
    async with ClientSession(read, write) as session:
        await session.initialize()
        tools = (await session.list_tools()).tools
        assert {t.name for t in tools} == {"ward_inbox", "ward_case"}
        assert all(t.annotations.readOnlyHint for t in tools)
        result = await session.call_tool("ward_inbox", {})
        assert not result.isError
        inbox = result.structuredContent
        assert inbox["total"] == 3 and inbox["waiting"] == 3
        assert {item["signal"] for item in inbox["cases"]} == {"release", "550", "identity"}
        assert "web-01" not in json.dumps(inbox)
        item = await session.call_tool("ward_case", {"case_id": 1})
        assert item.structuredContent["proof"] == "Signed match"
        assert (await session.call_tool("ward_case", {"case_id": 5})).isError
        if revoke:
            revoke()
            assert (await session.call_tool("ward_inbox", {})).isError


async def run(root):
    api = port()
    env = dict(os.environ, HORUS_ROOT=str(root), WARD_CRED=str(root / "keys"))
    cmd = [sys.executable, "-I", "scripts/horus.py", "--org", "lab", "--port", api]

    def cli(*args, data=None):
        return subprocess.check_output([*cmd, *args], env=env, input=data)

    cli("init", "--mode", "demo")
    cli("grant", "assistant", "observer", "studio", "lab")
    cli("grant", "monitor", "sensor", "studio", "lab")
    credential = root / "keys/horus/lab/assistant.json"
    args = ["-I", "scripts/ward_mcp.py", "--credential", str(credential), "--port", api]
    with service([*cmd, "serve"], env, api):
        event = {
            "id": "a",
            "asset": "web-01",
            "episode": "job",
            "category": "identity",
            "level": 6,
            "at": int(time.time()),
        }
        cli("signal", "monitor", data=json.dumps(event).encode())
        async with stdio_client(StdioServerParameters(command=sys.executable, args=args)) as streams:
            await check(*streams)
        gateway = port()
        key = secrets.token_hex(32)
        keyfile = root / "gateway"
        keyfile.touch(mode=0o600)
        keyfile.write_text(key)
        with service([sys.executable, *args, "--http", gateway, "--gateway-key", str(keyfile)], env, gateway):
            url = "http://127.0.0.1:" + gateway + "/mcp"
            async with httpx.AsyncClient(trust_env=False) as client:
                assert (await client.post(url)).status_code == 401
                client.headers["Authorization"] = "Bearer " + key
                assert (await client.post(url, headers={"Origin": "https://example.org"})).status_code == 403
                assert (await client.post(url, headers={"Host": "example.org"})).status_code == 403
                async with streamable_http_client(url, http_client=client) as (read, write, _):
                    await check(read, write, lambda: cli("revoke", "assistant"))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder:
        asyncio.run(run(Path(folder)))
    print("Ward MCP passed over stdio and HTTP with project isolation, signal intake and live revocation.")
