# SPDX-License-Identifier: GPL-2.0-only
"""Loopback, bearer-only Ward API. No session cookies or ambient authority."""

import http.server
import json
import re
import threading
from contextlib import contextmanager
from pathlib import Path

from . import adapters as io
from . import brain, herdr, sample, signals
from . import core as c

WEB = Path(__file__).with_name("web")
STATIC = {
    "/ward.svg": ("ward.svg", "image/svg+xml"),
    "/identity.css": ("identity.css", "text/css"),
    "/": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/style.css": ("style.css", "text/css"),
}
# Keep the asset list explicit. Never resolve a request path against the filesystem.
for asset, mime in {
    "fonts/cormorant-garamond-latin-wght-normal.woff2": "font/woff2",
    "fonts/inter-latin-wght-normal.woff2": "font/woff2",
    "fonts/jetbrains-mono-latin-wght-normal.woff2": "font/woff2",
}.items():
    file = "vendor/ormus/" + asset
    STATIC["/" + file] = (file, mime)
BUSY = threading.BoundedSemaphore(1)


def identity(db, token):
    found = db.execute(
        "SELECT * FROM identities WHERE hash=? AND expires>?", (io.token_hash(token), c.stamp())
    ).fetchone()
    if not token or not found:
        raise PermissionError
    return dict(found)


def allowed(who, *roles):
    if who["role"] not in roles:
        raise PermissionError


def request(db, who, route, p):
    actor = who["name"]
    if route == "brief":
        allowed(who, "observer")
        return signals.brief(db, who, p)
    if route == "heartbeat":
        from . import operations

        allowed(who, "sensor")
        return operations.heartbeat(db, who, p)
    if route == "signal":
        allowed(who, "sensor")
        return {"id": signals.receive(db, who, p)}
    if route in ("inbox", "reply"):
        allowed(who, "agent")
        if p["session"] != who["session"]:
            raise PermissionError
        if who["session"].startswith("hc."):
            herdr.check(who, route)
        if route == "inbox":
            return c.project_cases(db, who)
        c.reply(db, who, c.case(db, p["id"], p["rev"]), p.get("reference", ""))
        return {"accepted": True}
    if route == "collect":
        allowed(who, "collector")
        return {"id": io.ingest(db, who, p)}
    if route == "verify":
        allowed(who, "verifier", "operator")
        target = c.case(db, p["id"], p["rev"])
        if who["role"] == "verifier" and target["project"] != who["project"]:
            raise PermissionError
        return c.verify(db, target, p["record"], p["signature"], actor)
    allowed(who, "operator", "reader")
    if route == "board":
        from . import operations

        result = c.snapshot(db)
        if result["mode"] != "demo":
            result["operations"] = operations.status(db)
        return result
    if route == "case":
        return c.details(db, p["id"])
    allowed(who, "operator")
    if route == "decide":
        c.decide(db, c.case(db, p["id"], p["rev"]), p["action"], actor, p.get("reference", ""))
    elif route == "assign":
        c.asset(db, p["asset"], p["project"], p["owner"])
    elif route == "approve":
        c.approve(db, p["asset"], p["digest"], int(p["until"]), actor)
    elif route == "revoke":
        c.require(db.execute("UPDATE policies SET revoked=1 WHERE id=? AND revoked=0", (p["id"],)).rowcount)
        c.audit(db, None, actor, "revoked", f"Playbook {int(p['id'])}")
    elif route == "automation":
        c.require(p["value"] in ("on", "off"))
        c.put(db, "automation", p["value"])
        c.audit(db, None, actor, "automation", p["value"])
    elif route == "logout":
        db.execute("DELETE FROM identities WHERE name=?", (actor,))
    else:
        raise ValueError("Unknown operation")
    return {"ok": True}


@contextmanager
def worker_slot():
    c.require(BUSY.acquire(blocking=False), "Horus is already investigating")
    try:
        yield
    finally:
        BUSY.release()


def investigate(path, token, p):
    # The CLI can start a local run. HTTP callers always supply a string (including missing credentials).

    with c.transaction(path, False) as db:
        if token is not None:
            allowed(identity(db, token), "operator")
        row = c.case(db, p["id"], p["rev"])
        facts = {k: row[k] for k in ("count", "signal", "level", "proof", "state", "source")}
        facts["rule_description"] = row["title"] if row["source"] in ("wazuh", "collector", "fixture") else "unknown"
        facts["owner_assigned"] = bool(row["owner"])
        facts["agent_claims"] = db.execute(
            "SELECT count(*) FROM history WHERE case_id=? AND kind='claim'", (row["id"],)
        ).fetchone()[0]
        facts["previous"] = c.rows(
            db,
            """SELECT state,proof FROM cases WHERE asset=? AND signal=? AND id<?
            ORDER BY id DESC LIMIT 4""",
            row["asset"],
            row["signal"],
            row["id"],
        )
    with worker_slot():
        try:
            answer = brain.assess(facts)
        except Exception as e:
            raise ValueError("Local inference unavailable. The case and escalation remain active.") from e
    with c.transaction(path) as db:
        if token is not None:
            allowed(identity(db, token), "operator")
        c.require(c.case(db, p["id"], p["rev"]) == row, "New evidence arrived. Run the assessment again.")
        c.audit(db, row["id"], "Horus", "assessment", answer)
        c.put(db, f"assessment.{row['id']}", f"{row['rev']}.{row['count']}")
    return {"ok": True}


class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(10)

    def respond(self, status, data, mime="application/json"):
        body = data if isinstance(data, bytes) else json.dumps(data).encode()
        self.send_response(status)
        self.send_header(
            "Content-Type", mime + ("; charset=utf-8" if mime.startswith("text/") or mime == "application/json" else "")
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; " + "frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'none'",
        )
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def local(self):
        host = self.headers.get("Host", "")
        return (
            host in (f"localhost:{self.server.server_port}", f"127.0.0.1:{self.server.server_port}")
            and self.headers.get("Origin", "http://" + host) == "http://" + host
        )

    def do_GET(self):
        if not self.local() or self.path not in STATIC:
            return self.respond(404, {})
        file, mime = STATIC[self.path]
        body = (WEB / file).read_bytes()
        if self.path == "/":
            mode = "sample" if self.server.path is None else "host"
            body = body.replace(b"<body ", f'<body data-mode="{mode}" '.encode(), 1)
        self.respond(200, body, mime)

    def do_POST(self):
        if (
            not self.local()
            or not re.fullmatch("/api/[a-z]+", self.path)
            or self.headers.get_content_type() != "application/json"
        ):
            return self.respond(403, {})
        try:
            length = int(self.headers.get("Content-Length", "0"))
            c.require(0 < length <= 8192)
            data = json.loads(self.rfile.read(length))
            c.require(isinstance(data, dict))
            route = self.path[5:]
            token = self.headers.get("Authorization", "").removeprefix("Bearer ")
            path = self.server.path
            if path is None:
                answer = self.server.samples.request(route, token, data, request)
            elif route == "assess":
                answer = investigate(path, token, data)
            else:
                with c.transaction(path) as db:
                    if route == "pair":
                        answer = {"code": io.pair(db, data["hash"]), "org": c.setting(db, "org")}
                    else:
                        answer = request(db, identity(db, token), route, data)
        except PermissionError:
            return self.respond(401, {"error": "Access denied"})
        except (KeyError, TypeError, OverflowError, UnicodeError, json.JSONDecodeError, RecursionError):
            return self.respond(400, {"error": "Invalid request"})
        except ValueError as e:
            return self.respond(400, {"error": str(e)[:120]})
        except Exception:  # noqa: BLE001 - never disclose internals to a web client
            return self.respond(500, {"error": "Request failed"})
        return self.respond(200, answer)


@contextmanager
def listener(path, port):
    with http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler) as srv:
        srv.path = path
        if path is None:
            srv.samples = sample.Samples()
        print(f"Ward · http://127.0.0.1:{srv.server_port}", flush=True)
        yield srv


def serve(path, port):
    with listener(path, port) as srv:
        srv.serve_forever()
