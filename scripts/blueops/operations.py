# SPDX-License-Identifier: GPL-2.0-only
"""Independent monitoring, assessment and delivery workers for a single saved workspace."""

import json
import secrets
import sqlite3
import sys
import threading

from . import adapters as io
from . import core as c
from . import server


def configure(db, asset, seconds):
    """Only an operator can set an expected heartbeat and its deadline."""
    c.require(type(seconds) is int and 15 <= seconds <= 86400, "Use a heartbeat deadline of 15 to 86400 seconds")
    row = c.one(db, "SELECT project FROM assets WHERE asset=?", c.label(asset))
    c.require(row["project"], "Assign an owner and project first")
    key = "expect." + asset
    c.require(not c.setting(db, key), "Heartbeat already configured")
    c.put(db, key, json.dumps({"timeout": seconds, "started": c.stamp(), "seen": 0, "incident": None}))
    c.audit(db, None, "local", "monitor", f"Expected heartbeat for {asset} every {seconds} seconds")


def heartbeat(db, who, data):
    c.require(set(data) == {"asset"} and who["role"] == "sensor")
    asset = c.label(data["asset"])
    c.one(db, "SELECT 1 FROM assets WHERE project=? AND asset=?", who["project"], asset)
    key = "expect." + asset
    config = c.setting(db, key)
    c.require(config, "Heartbeat not configured")
    sweep(db, record=False)
    cfg = json.loads(c.setting(db, key))
    if cfg["incident"]:
        c.audit(
            db, cfg["incident"], who["name"], "recovered", "Heartbeat received again. Verify recovery before closing."
        )
    now = c.stamp()
    cfg.update(seen=now, incident=None)
    db.execute("UPDATE assets SET health='active',seen=? WHERE asset=?", (now, asset))
    c.put(db, key, json.dumps(cfg))
    return {"accepted": True}


def monitors(db):
    return [
        {"asset": row["key"][7:], **json.loads(row["value"])}
        for row in c.rows(db, "SELECT key,value FROM settings WHERE key LIKE 'expect.%' ORDER BY key")
    ]


def sweep(db, *, record=True):
    now = c.stamp()
    guard_feed(db, now)
    for cfg in monitors(db):
        asset = cfg.pop("asset")
        if now - (cfg["seen"] or cfg["started"]) < cfg["timeout"]:
            continue
        if not cfg["incident"]:
            uid = secrets.token_hex(16)
            cfg["incident"] = c.observe(
                db,
                source="watchdog",
                uid=uid,
                machine=asset,
                signal="heartbeat",
                episode=uid,
                level=12,
                at=now,
                title="Monitoring heartbeat missed",
            )
            c.put(db, "expect." + asset, json.dumps(cfg))
        db.execute("UPDATE assets SET health='silent' WHERE asset=?", (asset,))
    c.deadline(db)
    if record:
        c.put(db, "sweep_at", now)


def status(db):
    now = c.stamp()
    jobs = {}
    for name, limit in (("sweep", 20), ("wazuh", 180), ("delivery", 75), ("review", 240), ("digest", 60)):
        if name != "sweep" and c.setting(db, "job." + name) != "on":
            continue
        last = int(c.setting(db, "poll_at" if name == "digest" else name + "_at", "0"))
        jobs[name] = {
            "at": last,
            "ok": 0 <= now - last <= limit and c.setting(db, name + "_error") != "yes" and last > 0,
        }
    routes = {row[0][6:] for row in db.execute("SELECT key FROM settings WHERE key LIKE 'route.%' AND value!=''")}
    watches = monitors(db)
    gaps = []
    if not all(v["ok"] for v in jobs.values()):
        gaps.append("Worker stopped, late or failing")
    feed = None
    if "digest" in jobs:
        updated = int(c.setting(db, "digest_at", "0"))
        feed = {
            "updated": updated,
            "count": int(c.setting(db, "digest_count", "0")),
            "groups": int(c.setting(db, "digest_groups", "0")),
        }
        if not updated or not -30 <= now - updated < 1200:
            gaps.append("Alert summary is stale")
    if not watches:
        gaps.append("Individual machine heartbeats unconfigured")
    if not watches and "wazuh" not in jobs and "digest" not in jobs:
        gaps.append("No source under continuous supervision")
    if any(not r["seen"] or r["incident"] or now - r["seen"] >= r["timeout"] for r in watches):
        gaps.append("Missing heartbeat")
    if "delivery" not in jobs or not {"owner", "fallback"}.issubset(routes):
        gaps.append("Owner and backup delivery incomplete")
    failed = db.execute(
        """SELECT count(*) FROM deliveries d JOIN cases c ON c.id=d.case_id AND c.rev=d.rev
        WHERE d.state IN ('uncertain','exhausted','rejected') OR
        (d.state IN ('pending','sending') AND d.due<?)""",
        (now - 120,),
    ).fetchone()[0]
    if failed:
        gaps.append("Overdue or unconfirmed delivery")
    return {"feed": feed, "workers": jobs, "heartbeats": watches, "gaps": gaps, "ok": not gaps}


def review(path, limit):
    with c.transaction(path, False) as db:
        cases = c.rows(
            db,
            """SELECT c.id,c.rev FROM cases c JOIN events e ON e.case_id=c.id
            LEFT JOIN settings s ON s.key='assessment.'||c.id
            WHERE c.state='open' GROUP BY c.id
            HAVING coalesce(s.value,'')!=c.rev||'.'||count(*)
            ORDER BY c.level DESC,c.id DESC LIMIT ?""",
            limit,
        )
    for row in cases:
        server.investigate(path, None, row)
    return len(cases)


def run(path, port, key, *, wazuh=False, deliver=False, assess=False, digest=None):
    """A blocked notification provider or model must never stall deadline processing."""
    stop = threading.Event()

    def tick():
        with c.transaction(path) as db:
            sweep(db)

    def send():
        io.dispatch(path, key.read_bytes())

    jobs = {"sweep": (3, tick)}
    if digest:
        c.require(not wazuh, "Choose either the indexer or a summary feed")
        jobs["digest"] = (15, lambda: follow(path, digest))
    if wazuh:
        jobs["wazuh"] = (60, lambda: io.sync(path))
    if deliver:
        c.require(key.is_file() and len(key.read_bytes()) == 32, "Configure delivery first")
        jobs["delivery"] = (1, send)
    if assess:
        jobs["review"] = (30, lambda: review(path, 1))

    def loop(name, seconds, job):
        while not stop.is_set():
            try:
                err = ""
                try:
                    job()
                except Exception:  # noqa: BLE001 - isolate providers and withhold private upstream errors
                    err = "yes"
                with c.transaction(path) as db:
                    if (c.setting(db, name + "_error") == "yes") != bool(err):
                        c.audit(db, None, "service", name, "Worker failed" if err else "Worker recovered")
                    c.put(db, name + "_error", err)
                    c.put(db, "poll_at" if name == "digest" else name + "_at", c.stamp())
            except (sqlite3.Error, OSError):
                print("Ward worker status could not be saved", file=sys.stderr)
            stop.wait(seconds)

    with server.listener(path, port) as http:
        with c.transaction(path) as db:
            c.require(c.setting(db, "mode") != "demo", "Use a saved non-demo workspace")
            if digest and not c.setting(db, "digest_started"):
                c.put(db, "digest_started", c.stamp())
            for name in ("sweep", "delivery", "wazuh", "review", "digest"):
                c.put(db, "job." + name, "on" if name in jobs else "off")
                if name != "digest":
                    c.put(db, name + "_at", 0)
        for name, (seconds, job) in jobs.items():
            threading.Thread(target=loop, args=(name, seconds, job), daemon=True).start()
        try:
            http.serve_forever()
        finally:
            stop.set()


def follow(path, source):
    """Ingest one observation per new rule summary. The source has no per-event asset attribution."""
    from datetime import datetime

    def at(value):
        parsed = datetime.fromisoformat(value)
        c.require(parsed.tzinfo is not None)
        return int(parsed.timestamp())

    data = json.loads(source.read_bytes())
    updated = at(data["updated"])
    now = c.stamp()
    c.require(not data.get("error") and -30 <= now - updated < 1200 and isinstance(data["day"], list))
    with c.transaction(path) as db:
        previous = int(c.setting(db, "digest_at", "0"))
        c.require(updated >= previous)
        if updated == previous:
            return
        last_snapshot = int(c.setting(db, "last_sync", "0"))
        volume = 0
        for item in data["day"]:
            rule = c.label(str(item["rule"]))
            level = item["level"]
            c.require(
                rule.isdigit()
                and type(level) is int
                and 10 <= level <= 16
                and type(item["count"]) is int
                and item["count"] > 0
            )
            volume += item["count"]
            names = {c.label(x) for x in item["agents"]}
            name = next(iter(names)) if len(names) == 1 else "grouped-sources"
            latest = at(item["last"])
            c.require(0 < latest <= updated + 60)
            if latest <= max(last_snapshot, int(c.setting(db, "digest.rule." + rule, "0"))):
                continue
            db.execute("INSERT OR IGNORE INTO assets VALUES(?,'','','observed',?)", (name, latest))
            uid = f"{rule}.{latest}"
            cid = c.observe(
                db,
                source="digest",
                uid=uid,
                machine=name,
                signal=rule,
                episode=str(latest // 1800),
                level=level,
                at=latest,
                title="Wazuh rule " + rule + " · grouped alerts",
            )
            c.audit(
                db,
                cid,
                "digest",
                "summary",
                f"{item['count']} alerts in 24 hours across {len(names)} machines. One summary per update.",
            )
            c.put(db, "digest.rule." + rule, latest)
        c.put(db, "digest_at", updated)
        c.put(db, "digest_count", volume)
        c.put(db, "digest_groups", len(data["day"]))
        outage = c.setting(db, "feed_incident")
        if outage:
            c.audit(db, int(outage), "digest", "recovered", "Fresh summary received. Review the gap before closing.")
            c.put(db, "feed_incident", "")


def guard_feed(db, now):
    if c.setting(db, "job.digest") != "on":
        return
    since = int(c.setting(db, "digest_at") or c.setting(db, "digest_started") or now)
    if now - since < 1200 or c.setting(db, "feed_incident"):
        return
    uid = secrets.token_hex(16)
    cid = c.observe(
        db,
        source="watchdog",
        uid=uid,
        machine="alert-feed",
        signal="feed",
        episode=uid,
        level=12,
        at=now,
        title="Alert feed stopped reporting",
    )
    c.put(db, "feed_incident", cid)
