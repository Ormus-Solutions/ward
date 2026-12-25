# SPDX-License-Identifier: GPL-2.0-only
"""Ward case store. One database per organization. Call mutations inside a write transaction."""

import hashlib
import json
import re
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

SCHEMA = """
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT);
CREATE TABLE IF NOT EXISTS assets(asset TEXT PRIMARY KEY,project TEXT,owner TEXT,health TEXT,seen INT);
CREATE TABLE IF NOT EXISTS identities(name TEXT PRIMARY KEY,role TEXT,project TEXT,session TEXT,
    hash TEXT UNIQUE,expires INT);
CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY, asset TEXT, signal TEXT, episode TEXT, source TEXT,
    title TEXT,level INT,opened INT,updated INT,rev INT,state TEXT,ack TEXT,deadline INT,proof TEXT,
    UNIQUE(asset,source,signal,episode));
CREATE TABLE IF NOT EXISTS events(source TEXT,uid TEXT,case_id INT,at INT,digest TEXT,level INT,
    PRIMARY KEY(source,uid));
CREATE INDEX IF NOT EXISTS bycase ON events(case_id);
CREATE TABLE IF NOT EXISTS history(id INTEGER PRIMARY KEY,case_id INT,at INT,actor TEXT,kind TEXT,detail TEXT);
CREATE INDEX IF NOT EXISTS story ON history(case_id);
CREATE TABLE IF NOT EXISTS deliveries(id INTEGER PRIMARY KEY,case_id INT,rev INT,target TEXT,state TEXT,
    tries INT,due INT, UNIQUE(case_id,rev,target));
CREATE TABLE IF NOT EXISTS policies(id INTEGER PRIMARY KEY,asset TEXT,digest TEXT,until INT,approved TEXT,
    revoked INT DEFAULT 0);
CREATE TABLE IF NOT EXISTS receipts(case_id INT,rev INT,record TEXT,signature TEXT,result TEXT,PRIMARY KEY(case_id,rev,signature));
CREATE TABLE IF NOT EXISTS pairs(code TEXT PRIMARY KEY,hash TEXT,expires INT);
"""


def require(ok, message="Invalid request"):
    if not ok:
        raise ValueError(message)


def label(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", value), "Invalid identifier")
    return value


def digest(value):
    require(isinstance(value, str) and re.fullmatch("[a-f0-9]{64}", value), "Expected a SHA-256 digest")
    return value


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def stamp():
    return int(time.time())


def rows(db, sql, *args):
    return [dict(x) for x in db.execute(sql, args)]


def one(db, sql, *args):
    result = db.execute(sql, args).fetchone()
    require(result is not None, "Record unavailable")
    return dict(result)


def setting(db, key, default=""):
    found = db.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return found[0] if found else default


def put(db, key, value):
    db.execute("INSERT OR REPLACE INTO settings VALUES(?,?)", (key, str(value)))


@contextmanager
def transaction(path, write=True):
    db = sqlite3.connect(path, timeout=8, isolation_level=None)
    try:
        db.row_factory = sqlite3.Row
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield db
        db.commit()
    finally:
        db.close()


def init(path: Path, org, mode="self-hosted"):
    label(org)
    require(mode in ("demo", "self-hosted", "managed"))
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    require(not path.parent.stat().st_mode & 0o077, "Private directory required")
    path.touch(mode=0o600, exist_ok=True)
    require(not path.is_symlink() and not path.stat().st_mode & 0o077, "Private database required")
    with transaction(path) as db:
        db.executescript(SCHEMA)
        db.execute("BEGIN IMMEDIATE")
        if not setting(db, "org"):
            put(db, "org", org)
            put(db, "mode", mode)
            put(db, "automation", "off")
        require(setting(db, "org") == org and setting(db, "mode") == mode, "Instance already configured")


def audit(db, cid, actor, kind, detail):
    db.execute(
        "INSERT INTO history(case_id,at,actor,kind,detail) VALUES(?,?,?,?,?)", (cid, stamp(), actor, kind, detail)
    )


def asset(db, name, project, owner):
    old = db.execute("SELECT project FROM assets WHERE asset=?", (name,)).fetchone()
    if old and old[0] != project:
        db.execute("UPDATE policies SET revoked=1 WHERE asset=?", (name,))
        for row in rows(db, "SELECT id FROM cases WHERE asset=? AND state='open'", name):
            advance(
                db,
                case(db, row["id"]),
                "open",
                "Assignment changed",
                "operator",
                "Project changed. Review the new assignment.",
            )
    db.execute(
        """INSERT INTO assets VALUES(?,?,?,'unknown',0) ON CONFLICT(asset)
    DO UPDATE SET project=excluded.project,owner=excluded.owner""",
        (label(name), label(project), label(owner)),
    )
    audit(db, None, "operator", "assignment", f"{name} assigned to {project} / {owner}")


_ANY_REV = object()


def case(db, cid, rev=_ANY_REV):
    require(type(cid) is int and cid > 0)
    row = one(
        db,
        """SELECT c.*,coalesce(a.project,'') project,coalesce(a.owner,'') owner,
        (SELECT count(*) FROM events e WHERE e.case_id=c.id) count
        FROM cases c LEFT JOIN assets a USING(asset) WHERE c.id=?""",
        cid,
    )
    require(rev is _ANY_REV or (type(rev) is int and row["rev"] == rev), "Case changed. Refresh and review it again.")
    return row


def queue(db, c, target):
    db.execute(
        "INSERT OR IGNORE INTO deliveries(case_id,rev,target,state,tries,due) VALUES(?,?,?,'pending',0,?)",
        (c["id"], c["rev"], target, stamp()),
    )


def invalidate(db, cid):
    db.execute("UPDATE deliveries SET state='superseded' WHERE case_id=? AND state IN ('pending','sending')", (cid,))


def advance(db, c, state, proof, actor, detail):
    now = stamp()
    invalidate(db, c["id"])
    db.execute(
        """UPDATE cases SET rev=rev+1,updated=?,state=?,ack=NULL,deadline=?,proof=?
        WHERE id=?""",
        (now, state, now + 900, proof, c["id"]),
    )
    changed = case(db, c["id"])
    audit(db, c["id"], actor, state, detail)
    queue(db, changed, "digest" if state == "handled" else "owner")
    return changed


def observe(db, *, source, uid, machine, signal, episode, level, at, title, sha=""):
    label(machine)
    label(signal)
    label(episode)
    label(source)
    require(type(at) is int and 0 < at <= stamp() + 60 and type(level) is int and 0 <= level <= 16)
    require(isinstance(uid, str) and 0 < len(uid) <= 512)
    require(isinstance(title, str) and 0 < len(title) <= 180)
    if sha:
        digest(sha)
    uid = hashlib.sha256(uid.encode()).hexdigest()
    seen = db.execute("SELECT case_id FROM events WHERE source=? AND uid=?", (source, uid)).fetchone()
    if seen:
        old = one(
            db,
            """SELECT c.asset,c.episode,c.signal,e.digest,e.level,e.at FROM events e
             JOIN cases c ON c.id=e.case_id WHERE e.source=? AND e.uid=?""",
            source,
            uid,
        )
        require(
            tuple(old.values()) == (machine, episode, signal, sha, level, at), "Reused event ID with different data"
        )
        return seen[0]
    now = stamp()
    cur = db.execute(
        """INSERT OR IGNORE INTO cases(asset,signal,episode,source,title,level,opened,updated,
        rev,state,deadline,proof) VALUES(?,?,?,?,?,?,?,?,1,'open',?,'No independent verification')""",
        (machine, signal, episode, source, title, level, now, now, now + 900),
    )
    cid = one(
        db,
        "SELECT id FROM cases WHERE asset=? AND source=? AND signal=? AND episode=?",
        machine,
        source,
        signal,
        episode,
    )["id"]
    c = case(db, cid)
    db.execute("INSERT INTO events VALUES(?,?,?,?,?,?)", (source, uid, cid, at, sha, level))
    db.execute("UPDATE cases SET level=max(level,?),updated=? WHERE id=?", (level, now, cid))
    if cur.rowcount:
        audit(db, cid, source, "observed", f"{title} · level {level}")
        queue(db, c, "owner")
    elif c["state"] == "handled" or level > c["level"] or sha or c["proof"] != "No independent verification":
        advance(db, c, "open", "Evidence changed", source, "New evidence requires review")
    else:
        # Keep one notification per group and invalidate browser decisions on older evidence.
        db.execute("UPDATE cases SET rev=rev+1 WHERE id=?", (cid,))
        db.execute("UPDATE deliveries SET rev=rev+1 WHERE case_id=? AND rev=? AND state='pending'", (cid, c["rev"]))
    return cid


def decide(db, c, action, actor, reference=""):
    if action == "reopen":
        require(c["state"] == "handled")
        return advance(db, c, "open", "Reopened", actor, "Reopened for review")
    require(c["state"] == "open")
    if action == "ack":
        require(not c["ack"], "Case already claimed")
        db.execute("UPDATE cases SET ack=? WHERE id=?", (actor, c["id"]))
        db.execute(
            "UPDATE deliveries SET state='acknowledged' WHERE case_id=? AND target IN ('owner','fallback') AND state='pending'",
            (c["id"],),
        )
        audit(db, c["id"], actor, "ack", "Human owner acknowledged")
    elif action == "resolve":
        if c["source"] == "watchdog" and c["signal"] == "feed":
            require(
                not setting(db, "feed_incident") and stamp() - int(setting(db, "digest_at", "0")) < 1200,
                "Wait for fresh monitoring data",
            )
        elif c["source"] == "watchdog":
            cfg = json.loads(setting(db, "expect." + c["asset"], "{}"))
            require(
                cfg.get("seen") and stamp() - cfg["seen"] < cfg["timeout"] and not cfg.get("incident"),
                "Wait for the heartbeat to recover",
            )
        label(reference)
        return advance(db, c, "handled", "Human review", actor, "Reviewed against " + reference)
    else:
        raise ValueError("Unknown decision")


def deadline(db):
    # A grouped observation can advance rev without starting a new escalation cycle.
    for c in rows(
        db,
        """SELECT * FROM cases c WHERE state='open' AND ack IS NULL AND deadline<=?
        AND NOT EXISTS (SELECT 1 FROM deliveries f WHERE f.case_id=c.id AND f.target='fallback'
        AND f.rev >= (SELECT max(o.rev) FROM deliveries o WHERE o.case_id=c.id AND o.target='owner'))""",
        stamp(),
    ):
        queue(db, c, "fallback")


def project_cases(db, identity):
    require(identity["role"] == "agent" and identity["expires"] > stamp())
    return rows(
        db,
        """SELECT c.id,c.rev,c.asset,c.level,c.signal,c.opened,c.title,c.episode,
                (SELECT count(*) FROM events WHERE case_id=c.id) count FROM cases c
                JOIN assets a USING(asset) WHERE a.project=? AND c.state='open' ORDER BY c.level DESC,c.id""",
        identity["project"],
    )


def reply(db, identity, c, reference):
    require(
        identity["role"] == "agent"
        and identity["expires"] > stamp()
        and identity["project"] == c["project"]
        and c["state"] == "open",
        "Assignment unavailable",
    )
    actor = identity["name"] + "@" + identity["session"]
    detail = "Project acknowledged" if not reference else "Unverified release reference " + label(reference)
    if not db.execute(
        "SELECT 1 FROM history WHERE case_id=? AND actor=? AND kind='claim' AND detail=?", (c["id"], actor, detail)
    ).fetchone():
        audit(db, c["id"], actor, "claim", detail)


def approve(db, machine, sha, until, actor):
    require(stamp() < until <= stamp() + 30 * 86400, "Expiry must be within 30 days")
    one(db, "SELECT 1 FROM assets WHERE asset=?", label(machine))
    cur = db.execute(
        "INSERT INTO policies(asset,digest,until,approved) VALUES(?,?,?,?)", (machine, digest(sha), until, actor)
    )
    audit(db, None, actor, "approved", f"Release playbook {cur.lastrowid} on {machine}")
    return cur.lastrowid


def verify(db, c, record, signature, actor):
    """Match all independent observations. Neither the agent nor Horus supplies a trust verdict."""
    require(c["state"] == "open" and c["signal"] == "release" and c["source"] == "collector")
    require(set(record) == {"org", "asset", "episode", "digest", "start", "end", "reference"})
    require(type(record["start"]) is int and type(record["end"]) is int)
    label(record["reference"])
    digest(record["digest"])
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(setting(db, "public_key")))
        key.verify(bytes.fromhex(signature), canonical(record))
    except (ValueError, InvalidSignature) as exc:
        raise ValueError("Untrusted deployment receipt") from exc
    require(
        record["org"] == setting(db, "org") and record["asset"] == c["asset"] and record["episode"] == c["episode"],
        "Receipt belongs to another scope",
    )
    relevant = rows(db, "SELECT at,digest FROM events WHERE case_id=?", c["id"])
    ok = bool(relevant) and all(
        e["digest"] == record["digest"] and record["start"] <= e["at"] <= record["end"] for e in relevant
    )
    require(0 < record["end"] - record["start"] <= 3600, "Invalid release window")
    proof = "Signed match" if ok else "Conflicting evidence"
    db.execute(
        "INSERT OR IGNORE INTO receipts VALUES(?,?,?,?,?)",
        (c["id"], c["rev"], canonical(record).decode(), signature, proof),
    )
    audit(db, c["id"], actor, "verification", proof + " · " + record["reference"])
    policy = db.execute(
        "SELECT id FROM policies WHERE asset=? AND digest=? AND until>? AND revoked=0 ORDER BY id DESC",
        (c["asset"], record["digest"], stamp()),
    ).fetchone()
    conflict = db.execute(
        "SELECT 1 FROM receipts WHERE case_id=? AND result='Conflicting evidence'", (c["id"],)
    ).fetchone()
    if conflict:
        proof = "Conflicting evidence"
    previously_handled = db.execute("SELECT 1 FROM history WHERE case_id=? AND kind='handled'", (c["id"],)).fetchone()
    if (
        policy
        and ok
        and not conflict
        and not previously_handled
        and c["level"] < 10
        and setting(db, "automation") == "on"
    ):
        return advance(db, c, "handled", proof, "policy", f"Verified release under playbook {policy[0]}")
    if c["proof"] != proof:
        db.execute("UPDATE cases SET proof=?,rev=rev+1,updated=? WHERE id=?", (proof, stamp(), c["id"]))
        db.execute("UPDATE deliveries SET rev=rev+1 WHERE case_id=? AND rev=? AND state='pending'", (c["id"], c["rev"]))
    return case(db, c["id"])


def snapshot(db):
    deadline(db)
    return {
        "routes": [r[0][6:] for r in db.execute("SELECT key FROM settings WHERE key LIKE 'route.%' AND value!=''")],
        "org": setting(db, "org"),
        "summary": json.loads(setting(db, "summary", "null")),
        "mode": setting(db, "mode"),
        "automation": setting(db, "automation"),
        "dashboard": setting(db, "dashboard"),
        "last_sync": setting(db, "last_sync"),
        "fleet_sync": setting(db, "fleet_sync"),
        "sync_error": setting(db, "sync_error"),
        "cases": rows(
            db,
            """SELECT c.*,coalesce(a.project,'') project,coalesce(a.owner,'') owner,
            (SELECT count(*) FROM events WHERE case_id=c.id) count FROM cases c LEFT JOIN assets a USING(asset)
            ORDER BY state DESC,level DESC,updated DESC,id DESC""",
        ),
        "assets": rows(db, "SELECT * FROM assets ORDER BY asset"),
        "agents": rows(
            db, "SELECT name,role,project,session,expires FROM identities WHERE role!='operator' ORDER BY name"
        ),
        "policies": rows(db, "SELECT * FROM policies ORDER BY id DESC"),
        "history": rows(db, "SELECT * FROM history ORDER BY id DESC LIMIT 200"),
        "deliveries": rows(db, "SELECT * FROM deliveries ORDER BY id DESC LIMIT 200"),
    }


def details(db, cid):
    c = case(db, cid)
    return {
        "case": c,
        "assessment_current": setting(db, f"assessment.{cid}") == f"{c['rev']}.{c['count']}",
        "history": rows(db, "SELECT * FROM history WHERE case_id=? ORDER BY id DESC", cid),
        "events": rows(db, "SELECT * FROM events WHERE case_id=? ORDER BY at DESC", cid),
        "receipts": rows(db, "SELECT rev,record,signature,result FROM receipts WHERE case_id=?", cid),
        "delivery": rows(db, "SELECT * FROM deliveries WHERE case_id=? ORDER BY id DESC", cid),
    }
