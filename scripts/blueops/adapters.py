# SPDX-License-Identifier: GPL-2.0-only
"""Local adapters. No terminal injection. Forward only case references to configured receivers."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import secrets
import time
from pathlib import Path
from urllib.parse import urlsplit

from . import core as c


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def register(db, name, role, project, session, token, ttl=86400):
    c.require(role in ("operator", "agent", "collector", "reader", "verifier", "sensor", "observer"))
    if role == "sensor":
        c.label("sensor." + name)
    c.label(name)
    c.label(project)
    c.label(session)
    c.require(0 < ttl <= 30 * 86400)
    db.execute(
        "INSERT OR REPLACE INTO identities VALUES(?,?,?,?,?,?)",
        (name, role, project, session, token_hash(token), c.stamp() + ttl),
    )
    c.audit(db, None, "local", "registered", f"{role} · {name} · {project}")


def pair(db, hashed):
    now = c.stamp()
    db.execute("DELETE FROM pairs WHERE expires<=?", (now,))
    c.require(db.execute("SELECT count(*) FROM pairs").fetchone()[0] < 64, "Pairing busy")
    code = secrets.token_hex(5)
    db.execute("INSERT INTO pairs VALUES(?,?,?)", (code, c.digest(hashed), now + 180))
    return code


def allow(db, code):
    row = c.one(db, "SELECT * FROM pairs WHERE code=? AND expires>?", code, c.stamp())
    db.execute(
        "INSERT INTO identities VALUES(?,?,?,?,?,?)",
        ("browser-" + code, "operator", "ward", "owner", row["hash"], c.stamp() + 43200),
    )
    db.execute("DELETE FROM pairs WHERE code=?", (code,))
    c.audit(db, None, "local", "pair", "Paired local browser")


def ingest(db, identity, payload):
    c.require(identity["role"] == "collector")
    machine = c.label(payload["asset"])
    c.one(db, "SELECT 1 FROM assets WHERE asset=? AND project=?", machine, identity["project"])
    return c.observe(
        db,
        source="collector",
        uid=identity["name"] + "/" + c.label(payload["id"]),
        machine=machine,
        signal="release",
        episode=c.label(payload["episode"]),
        level=payload["level"],
        at=payload["at"],
        title="Monitored release changed",
        sha=c.digest(payload["digest"]),
    )


def query(now, after):
    return {
        "size": 5000,
        "track_total_hits": True,
        "sort": [{"timestamp": "asc"}],
        "_source": ["agent.name", "rule.id", "rule.level"],
        "query": {
            "bool": {
                "filter": [
                    {"range": {"timestamp": {"gte": after, "lte": now}}},
                    {"range": {"rule.level": {"gte": 10}}},
                ]
            }
        },
    }


def fetch(db_path, source):
    """Fetch only IDs and classification metadata, no alert text or log lines."""
    now = c.stamp()
    with c.transaction(db_path, False) as db:
        c.require(c.setting(db, "mode") != "demo", "Demo is isolated")
        last = int(c.setting(db, "last_sync") or now - 23 * 3600)
    hits = []
    spans = [(max(0, last - 3600) * 1000, now * 1000)]
    while spans:
        lower, upper = spans.pop()
        data = source.search(query(upper, lower))
        page = data["hits"]["hits"]
        total = data["hits"]["total"]
        c.require(
            not data.get("timed_out") and data["_shards"]["failed"] == 0 and total.get("relation", "eq") == "eq",
            "Incomplete indexer result",
        )
        if total["value"] > len(page):
            c.require(lower < upper and page and total["value"] <= 100000, "Collection window too large")
            mid = (lower + upper) // 2
            spans.extend([(mid + 1, upper), (lower, mid)])
        else:
            c.require(len(page) == total["value"], "Incomplete indexer result")
            hits.extend(page)
    overview = source.search(
        {
            "size": 0,
            "query": {"range": {"timestamp": {"gte": (now - 86400) * 1000, "lt": now * 1000}}},
            "aggs": {
                "levels": {"terms": {"field": "rule.level", "size": 20}},
                "hours": {"date_histogram": {"field": "timestamp", "fixed_interval": "1h", "min_doc_count": 0}},
            },
        }
    )
    c.require(not overview.get("timed_out") and overview["_shards"]["failed"] == 0, "Incomplete summary")
    agg = overview["aggregations"]
    summary = {
        "levels": {str(int(b["key"])): int(b["doc_count"]) for b in agg["levels"]["buckets"]},
        "hours": {str(int(b["key"]) // 3600000): int(b["doc_count"]) for b in agg["hours"]["buckets"]},
    }
    fleet = source.inventory()
    with c.transaction(db_path) as db:
        for row in fleet or ():
            name = c.label(row["machine"])
            db.execute(
                """INSERT INTO assets VALUES(?,'','',?,?) ON CONFLICT(asset)
                DO UPDATE SET health=excluded.health,seen=excluded.seen""",
                (name, row["status"], now),
            )
        for hit in hits:
            obj = hit["_source"]
            name = c.label(obj["agent"]["name"])
            rule = c.label(str(obj["rule"]["id"]))
            at = int(hit["sort"][0]) // 1000
            db.execute("INSERT OR IGNORE INTO assets VALUES(?,'','','observed',?)", (name, now))
            c.observe(
                db,
                source="wazuh",
                uid=hit["_index"] + "/" + hit["_id"],
                machine=name,
                signal=rule,
                episode=str(at // 1800),
                level=int(obj["rule"]["level"]),
                at=at,
                title="Wazuh rule " + rule,
            )
        c.put(db, "summary", json.dumps(summary))
        if fleet is not None:
            c.put(db, "fleet_sync", now)
        c.put(db, "last_sync", max(now, int(c.setting(db, "last_sync") or 0)))
        c.put(db, "sync_error", "")
        return len(hits)


def sync(path):
    from .wazuh import Wazuh

    try:
        return fetch(path, Wazuh(path.parent.name))
    except Exception:
        with c.transaction(path) as db:
            c.put(db, "sync_error", "Collection incomplete. Last good cursor retained.")
        raise


def cards(path):
    with c.transaction(path, False) as db:
        return [
            {
                "id": f"status:horus:{r['id']}",
                "title": f"Horus · W-{r['id']:04d}",
                "pinned": True,
                "status": None,
                "card": {
                    "now": f"{r['asset']} · level {r['level']} · {r['count']} events",
                    "summary": "Owner acknowledged" if r["ack"] else "Review in Ward",
                    "kind": "waiting",
                    "choices": [],
                    "question": None,
                },
            }
            for r in c.rows(
                db,
                """SELECT c.id,c.asset,c.level,c.ack,count(*) count
            FROM cases c JOIN events e ON c.id=e.case_id WHERE state='open'
            GROUP BY c.id ORDER BY c.level DESC,c.id DESC LIMIT 6""",
            )
        ]


def endpoint(url):
    parts = urlsplit(url)
    c.require(
        parts.hostname
        and not parts.username
        and not parts.password
        and not parts.query
        and not parts.fragment
        and (parts.scheme == "https" or (parts.scheme == "http" and parts.hostname == "127.0.0.1")),
        "Use HTTPS or loopback HTTP",
    )
    return parts


def post(url, message, key):
    parts = endpoint(url)
    client = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    conn = client(parts.hostname, parts.port, timeout=5)
    body = c.canonical(message)
    try:
        conn.request(
            "POST",
            parts.path or "/",
            body,
            headers={
                "Content-Type": "application/json",
                "X-Ward-Signature": hmac.digest(key, body, "sha256").hex(),
                "Idempotency-Key": message["id"],
            },
        )
        status = conn.getresponse().status
        if 200 <= status < 300:
            return "sent"
        return "pending" if status in (429, 503) else "rejected"
    finally:
        conn.close()


def dispatch(path, key, send=post):
    """At most one outbound reference. Unknown outcomes need manual reconciliation."""
    with c.transaction(path) as db:
        now = c.stamp()
        c.deadline(db)
        db.execute("UPDATE deliveries SET state='uncertain' WHERE state='sending' AND due<?", (now - 60,))
        d = db.execute(
            """SELECT d.*,s.value url FROM deliveries d JOIN settings s ON s.key='route.'||d.target
        JOIN cases c ON c.id=d.case_id AND c.rev=d.rev
        WHERE d.state='pending' AND d.due<=? AND s.value!='' ORDER BY d.target='fallback' DESC,d.id LIMIT 1""",
            (now,),
        ).fetchone()
        if not d:
            return False
        db.execute("UPDATE deliveries SET state='sending',tries=tries+1,due=? WHERE id=?", (now, d["id"]))
        message = {"org": c.setting(db, "org"), "case": d["case_id"], "rev": d["rev"], "route": d["target"], "at": now}
        message["id"] = hashlib.sha256(c.canonical({**message, "at": 0})).hexdigest()
    # No evidence or resolution text leaves Ward. The recipient must fetch the current version.
    try:
        result = send(d["url"], message, key)
    except (OSError, http.client.HTTPException, ValueError):
        result = "uncertain"
    if result == "pending" and d["tries"] >= 2:
        result = "exhausted"
    with c.transaction(path) as db:
        db.execute(
            "UPDATE deliveries SET state=?,due=? WHERE id=? AND state='sending'",
            (result, now + 30 * 2 ** d["tries"], d["id"]),
        )
        c.audit(db, d["case_id"], "delivery", d["target"], result)
    return True


def write_private(path: Path, data: bytes):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    c.require(not path.parent.stat().st_mode & 0o077)
    with os.fdopen(os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)


def seed(db):
    """A separate synthetic organization, with a disposable release signer."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    c.require(c.setting(db, "mode") == "demo")
    if db.execute("SELECT 1 FROM cases").fetchone():
        return
    now = int(time.time())
    c.put(
        db,
        "summary",
        json.dumps(
            {
                "levels": {"3": 184, "5": 36, "7": 14, "11": 12},
                "hours": {
                    str(now // 3600 - 23 + i): v
                    for i, v in enumerate(
                        [4, 3, 2, 7, 4, 4, 3, 5, 4, 8, 6, 13, 5, 9, 4, 4, 7, 26, 18, 15, 27, 17, 22, 29]
                    )
                },
            }
        ),
    )
    c.put(db, "last_sync", now)
    signing = Ed25519PrivateKey.generate()
    c.put(db, "public_key", signing.public_key().public_bytes_raw().hex())
    c.put(db, "automation", "on")
    for name, project, owner, status in [
        ("web-01", "studio", "ops", "active"),
        ("api-01", "studio", "ops", "active"),
        ("desktop-01", "remote", "infra", "active"),
        ("backup-01", "vault", "infra", "active"),
        ("worker-01", "platform", "ops", "active"),
        ("db-01", "", "", "offline"),
    ]:
        db.execute("INSERT INTO assets VALUES(?,?,?,?,?)", (name, project, owner, status, now))
    for project in ["studio", "remote", "vault"]:
        register(db, project + "-agent", "agent", project, "demo", secrets.token_hex(32))
    good = hashlib.sha256(b"approved").hexdigest()
    c.approve(db, "web-01", good, now + 86400 * 7, "reviewer")
    for i, observed in enumerate([good, "0" * 64]):
        t = now - 3600 + i * 1800
        episode = f"deploy-{447 + i}"
        cid = c.observe(
            db,
            source="collector",
            uid=episode,
            machine="web-01",
            signal="release",
            episode=episode,
            level=7,
            at=t,
            title="Release matches approved build" if not i else "Release digest differs from approved build",
            sha=observed,
        )
        record = {
            "org": c.setting(db, "org"),
            "asset": "web-01",
            "episode": episode,
            "digest": good,
            "start": t - 60,
            "end": t + 60,
            "reference": episode,
        }
        c.audit(db, cid, "studio-agent", "claim", "Unverified release reference " + episode)
        c.verify(db, c.case(db, cid), record, signing.sign(c.canonical(record)).hex(), "verifier")
    for machine, signal, title, level, n in [
        ("backup-01", "backup", "Restore verification overdue", 5, 1),
        ("api-01", "550", "Integrity checksum changed", 7, 3),
        ("desktop-01", "521", "Possible kernel level rootkit", 11, 12),
    ]:
        for j in range(n):
            cid = c.observe(
                db,
                source="fixture",
                uid=machine + str(j),
                machine=machine,
                signal=signal,
                episode="baseline",
                level=level,
                at=now - 900 + j,
                title=title,
            )
        if machine == "backup-01":
            c.decide(db, c.case(db, cid), "ack", "infra")
    c.audit(
        db,
        cid,
        "Horus",
        "assessment",
        "The alerts occurred during a single scan. An application mount could explain them. Ask the owner for an independent installation record.",
    )
    row = c.case(db, cid)
    c.put(db, f"assessment.{cid}", f"{row['rev']}.{row['count']}")
    c.put(db, "automation", "off")
