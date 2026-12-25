# SPDX-License-Identifier: GPL-2.0-only
"""Project-scoped notification input and assistant views. All prose stays in Ward."""

from . import core as c

CATEGORIES = {
    "availability": "Service availability changed",
    "backup": "Backup check needs review",
    "configuration": "Configuration changed",
    "endpoint": "Endpoint monitor flagged a change",
    "file": "File monitor flagged a change",
    "identity": "Account activity needs review",
    "other": "External monitor requested review",
}


def receive(db, who, data):
    c.require(set(data) == {"id", "asset", "category", "episode", "level", "at"}, "Expected signal fields")
    asset = c.label(data["asset"])
    category = c.label(data["category"])
    c.require(category in CATEGORIES, "Unknown signal category")
    c.one(db, "SELECT 1 FROM assets WHERE asset=? AND project=?", asset, who["project"])
    # Keep unrelated monitors' grouping and idempotency domains separate.
    source = c.label("sensor." + who["name"])
    return c.observe(
        db,
        source=source,
        uid=c.label(data["id"]),
        machine=asset,
        signal=category,
        episode=c.label(data["episode"]),
        level=data["level"],
        at=data["at"],
        title=CATEGORIES[category],
    )


def brief(db, who, data):
    """Return bounded, structured fields. Exclude machine names, logs, notes, references and model prose."""
    c.require(set(data) in (set(), {"id"}))
    query = """FROM cases c JOIN assets a USING(asset) WHERE a.project=?"""
    project = who["project"]
    fields = """SELECT c.id,c.rev,c.level,c.updated,c.signal,c.state,c.proof,
        c.ack IS NOT NULL acknowledged,(SELECT count(*) FROM events WHERE case_id=c.id) events """
    if "id" in data:
        c.require(type(data["id"]) is int and 0 < data["id"] < 2**63)
        items = [c.one(db, fields + query + " AND c.id=?", project, data["id"])]
    else:
        items = c.rows(
            db,
            fields + query + " AND c.state='open' ORDER BY acknowledged,c.level DESC,c.updated DESC,c.id DESC LIMIT 20",
            project,
        )
    for item in items:
        key = item["signal"]
        if key not in CATEGORIES and key != "release" and not key.isdecimal():
            item["signal"] = "other"
        item["acknowledged"] = bool(item["acknowledged"])
    if "id" in data:
        return items[0]
    counts = c.one(
        db,
        """SELECT count(*) total, count(*) FILTER (WHERE c.ack IS NULL) waiting """ + query + " AND c.state='open'",
        project,
    )
    last = int(c.setting(db, "last_sync") or 0)
    return {
        **counts,
        "cases": items,
        "truncated": counts["total"] > len(items),
        "demo": c.setting(db, "mode") == "demo",
        "wazuh_last_sync": last or None,
        "wazuh_stale": bool(c.setting(db, "sync_error")) or not last or not 0 <= c.stamp() - last <= 300,
    }
