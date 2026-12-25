#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Horus local operations. Use with python3 -I scripts/horus.py --help."""

import argparse
import http.client
import json
import os
import secrets
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from blueops import adapters as io
from blueops import core as c
from blueops import herdr, operations, server


def project(args, creds):
    obj = json.loads((creds / (c.label(args.name) + ".json")).read_text())
    payload = {"session": obj["session"]}
    if args.command == "reply":
        payload.update(id=args.id, rev=args.rev, reference=args.reference)
    if args.command in ("collect", "verify", "signal", "heartbeat"):
        payload = json.load(sys.stdin)
    client = http.client.HTTPConnection("127.0.0.1", args.port, timeout=10)
    client.request(
        "POST",
        "/api/" + args.command,
        c.canonical(payload),
        headers={"Authorization": "Bearer " + obj["token"], "Content-Type": "application/json"},
    )
    result = client.getresponse()
    c.require(result.status == 200, "Project operation refused")
    doc = json.loads(result.read())
    if args.command == "signal":
        print(json.dumps(doc))
    elif args.command == "inbox":
        if args.cards:
            print(json.dumps({"cards": herdr.project_cards(doc)}))
            return
        for row in doc:
            print(f"W-{row['id']:04d} r{row['rev']} · {row['asset']} · rule {row['signal']} · {row['count']} events")
    else:
        print("Ward accepted the request")


def parse(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--org", default="local")
    parser.add_argument("--port", type=int, default=8746)
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("init").add_argument("--mode", choices=["self-hosted", "managed", "demo"], default="self-hosted")
    sub.add_parser("serve")
    sub.add_parser("health")
    s = sub.add_parser("expect")
    s.add_argument("asset")
    s.add_argument("seconds", type=int)
    s = sub.add_parser("run", help="Run a saved workspace with independent background workers")
    s.add_argument("--digest-state", type=Path, help="Follow a sanitized local rule summary")
    for feature in ("wazuh", "deliver", "review"):
        s.add_argument("--" + feature, action="store_true")
    sub.add_parser("sample", help="Serve isolated temporary demo sessions without fleet access")
    sub.add_parser("pair").add_argument("code")
    sub.add_parser("cards")
    sub.add_parser("report")
    sub.add_parser("review").add_argument("--limit", type=int, default=3)
    sub.add_parser("trust").add_argument("public_key_hex")
    sub.add_parser("dashboard").add_argument("url")
    s = sub.add_parser("route")
    s.add_argument("target", choices=["owner", "digest", "fallback"])
    s.add_argument("url")
    sub.add_parser("sync")
    s = sub.add_parser("watch")
    s.add_argument("--sync", action="store_true")
    s = sub.add_parser("assign")
    for name in ("asset", "project", "owner"):
        s.add_argument(name)
    s = sub.add_parser("grant")
    s.add_argument("name")
    s.add_argument("role", choices=["agent", "collector", "verifier", "reader", "sensor", "observer"])
    s.add_argument("project")
    s.add_argument("session")
    s = sub.add_parser("bind")
    s.add_argument("name")
    s.add_argument("project")
    sub.add_parser("revoke").add_argument("name")
    for name in ("inbox", "reply", "collect", "verify", "signal", "heartbeat"):
        s = sub.add_parser(name)
        s.add_argument("name")
        if name == "inbox":
            s.add_argument("--cards", action="store_true")
        if name == "reply":
            s.add_argument("id", type=int)
            s.add_argument("rev", type=int)
            s.add_argument("--reference", default="")
    return parser.parse_args(argv)


def main(argv):
    os.umask(0o077)
    args = parse(argv)
    org = c.label(args.org)
    root = Path(os.environ.get("HORUS_ROOT", Path.home() / ".local/state/ormus-ward/horus"))
    path = root / org / "ward.db"
    creds = Path(os.environ.get("WARD_CRED", Path.home() / ".credentials/ormus-ward")) / "horus" / org
    cmd = args.command
    key = creds / "webhook.key"
    if cmd in ("inbox", "reply", "collect", "verify", "signal", "heartbeat"):
        return project(args, creds)
    if cmd == "sample":
        return server.serve(None, args.port)
    if cmd == "init":
        c.init(path, org, args.mode)
        if args.mode == "demo":
            with c.transaction(path) as db:
                io.seed(db)
        print(f"Ward {org} · {path}")
        return
    c.require(path.is_file(), "Initialize this organization first")
    with c.transaction(path, False) as db:
        c.require(c.setting(db, "org") == org)
    if cmd == "run":
        return operations.run(
            path, args.port, key, wazuh=args.wazuh, deliver=args.deliver, assess=args.review, digest=args.digest_state
        )
    if cmd == "health":
        with c.transaction(path, False) as db:
            result = operations.status(db)
        print(json.dumps(result, indent=2))
        if not result["ok"]:
            raise SystemExit(2)
        return
    if cmd == "serve":
        return server.serve(path, args.port)
    if cmd == "sync":
        print(f"Fetched {io.sync(path)} events")
        return
    if cmd == "cards":
        print(json.dumps(io.cards(path)))
        return
    if cmd == "review":
        c.require(1 <= args.limit <= 20, "Limit must be 1 to 20")
        count = operations.review(path, args.limit)
        print(f"Horus reviewed {count} open cases locally")
        return
    if cmd == "watch":
        next_sync = 0
        while True:
            if args.sync and time.monotonic() >= next_sync:
                try:
                    io.sync(path)
                except Exception:  # noqa: BLE001 - collection must never block escalation
                    print("Collection failed. Cursor retained.", file=sys.stderr)
                next_sync = time.monotonic() + 60
            with c.transaction(path) as db:
                c.deadline(db)
            if key.exists():
                for _ in range(12):
                    if not io.dispatch(path, key.read_bytes()):
                        break
            time.sleep(5)
    with c.transaction(path) as db:
        if cmd == "expect":
            operations.configure(db, args.asset, args.seconds)
        elif cmd == "pair":
            io.allow(db, args.code)
        elif cmd == "report":
            data = c.snapshot(db)
            print(
                json.dumps(
                    {name: data[name] for name in ["org", "mode", "automation", "last_sync", "sync_error", "assets"]}
                    | {"counts": c.rows(db, "SELECT state,count(*) count FROM cases GROUP BY state")},
                    indent=2,
                )
            )
            return
        elif cmd == "trust":
            c.Ed25519PublicKey.from_public_bytes(bytes.fromhex(args.public_key_hex))
            c.put(db, "public_key", args.public_key_hex)
            db.execute("UPDATE policies SET revoked=1")
            c.put(db, "automation", "off")
            c.audit(db, None, "local", "trust", "Changed deployment verifier. All policies revoked.")
        elif cmd == "assign":
            c.asset(db, args.asset, args.project, args.owner)
        elif cmd == "route":
            if args.url != "off":
                io.endpoint(args.url)
                if not key.exists():
                    io.write_private(key, secrets.token_bytes(32))
            c.put(db, "route." + args.target, "" if args.url == "off" else args.url)
            c.audit(db, None, "local", "route", args.target)
        elif cmd == "dashboard":
            c.require(io.endpoint(args.url).scheme == "https")
            c.put(db, "dashboard", args.url)
        elif cmd in ("grant", "bind"):
            if cmd == "bind":
                args.session, _ = herdr.binding(args.name)
                args.role = "agent"
            else:
                c.require(not args.session.startswith("hc."), "Use bind for Herdr sessions")
            name = c.label(args.name)
            c.require(not name.startswith("browser-"))
            token = secrets.token_urlsafe(32)
            io.register(db, name, args.role, args.project, args.session, token)
            io.write_private(creds / (name + ".json"), c.canonical({"session": args.session, "token": token}))
        elif cmd == "revoke":
            db.execute("DELETE FROM identities WHERE name=?", (c.label(args.name),))
            (creds / (args.name + ".json")).unlink(missing_ok=True)
            c.audit(db, None, "local", "revoked", args.name)
    print(f"Ward {org} · {cmd} complete")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        pass
    except Exception as exc:  # noqa: BLE001 - redact upstream responses at CLI boundary
        sys.exit("Horus: " + (str(exc) if type(exc) is ValueError else type(exc).__name__))
