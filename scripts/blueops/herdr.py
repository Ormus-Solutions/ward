# SPDX-License-Identifier: GPL-2.0-only
"""Read-only Herdr Core session binding. No calls to terminal.send or terminal.keys."""

import hashlib
import json
import subprocess
from pathlib import Path

from .core import canonical, label, require


def binding(name):
    label(name)
    requests = [
        {"jsonrpc": "2.0", "id": i, "method": method, "params": {}}
        for i, method in enumerate(("hello", "terminal.list"))
    ]
    output = subprocess.run(
        [str(Path.home() / ".local/bin/hc"), "connect"],
        input=b"".join(canonical(req) + b"\n" for req in requests),
        capture_output=True,
        timeout=4,
        check=True,
    )
    for raw in output.stdout.splitlines():
        reply = json.loads(raw)
        if reply.get("id") != 1 or "result" not in reply:
            continue
        result = reply["result"]
        terminals = result["terminals"] if isinstance(result, dict) else result
        matches = [t for t in terminals if t.get("name") == name and t.get("state") == "live"]
        require(len(matches) == 1, "Expected one live Herdr terminal")
        t = matches[0]
        status = t.get("status") or {}
        ident = [t.get(k) for k in ("name", "address", "created_ms", "pid", "cwd")]
        ident.extend([status.get("app"), (t.get("labels") or {}).get("where"), (t.get("foreground") or {}).get("pid")])
        require(all(ident), "Incomplete session identity")
        return "hc." + hashlib.sha256(canonical(ident)).hexdigest()[:40], status["state"]
    raise ValueError("Herdr unavailable")


def check(identity, route):
    try:
        fingerprint, status = binding(identity["name"])
    except Exception as exc:
        raise PermissionError from exc
    if fingerprint != identity["session"]:
        raise PermissionError
    if route == "inbox":
        require(status in ("idle", "done"), "Project busy. Cases remain queued.")
    else:
        require(status in ("idle", "done", "working"), "Project unavailable")


def project_cards(rows):
    return [
        {
            "id": f"horus:{r['id']}:{r['rev']}",
            "title": f"Horus · W-{r['id']:04d}",
            "pinned": True,
            "status": None,
            "card": {
                "now": f"{r['asset']} · {r['count']} events · level {r['level']}",
                "summary": "Review in Ward. Supply a release reference if known.",
                "question": None,
                "choices": [],
                "kind": "waiting",
            },
        }
        for r in rows
    ]
