# SPDX-License-Identifier: GPL-2.0-only
"""Horus contract tests use fresh, disconnected instances and ephemeral signers."""

import hashlib
import hmac
import http.client
import json
import sys
import threading
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from blueops import adapters as io
from blueops import core as c
from blueops import herdr, server


@pytest.fixture
def path(tmp_path):
    p = tmp_path / "org" / "ward.db"
    c.init(p, "sample")
    return p


@pytest.fixture
def db(path):
    with c.transaction(path) as conn:
        c.asset(conn, "desktop-01", "studio", "ops")
        yield conn


def event(db, **kwargs):
    return c.observe(
        db,
        **(
            {
                "source": "collector",
                "uid": "id1",
                "machine": "desktop-01",
                "signal": "release",
                "episode": "build-1",
                "level": 7,
                "at": c.stamp() - 10,
                "title": "Change detected",
                "sha": "a" * 64,
            }
            | kwargs
        ),
    )


def who(role="agent", project="studio"):
    return {"name": "robot", "role": role, "project": project, "session": "session", "expires": c.stamp() + 500}


def sign(db):
    key = Ed25519PrivateKey.generate()
    c.put(db, "public_key", key.public_key().public_bytes_raw().hex())

    def submit(cid, **overrides):
        record = {
            "org": "sample",
            "asset": "desktop-01",
            "episode": "build-1",
            "digest": "a" * 64,
            "start": c.stamp() - 100,
            "end": c.stamp(),
            "reference": "ref-1",
        } | overrides
        return c.verify(db, c.case(db, cid), record, key.sign(c.canonical(record)).hex(), "verifier")

    return submit


def test_persistent_scope_and_cursor(path):
    with c.transaction(path) as db:
        event(db)
        c.asset(db, "desktop-01", "studio", "ops")
    with c.transaction(path) as db:
        assert c.case(db, 1)["owner"] == "ops"
    with pytest.raises(ValueError):
        c.init(path, "other")
    assert path.stat().st_mode & 0o077 == 0


def test_group_replay_revisions(db):
    t = c.stamp()
    for i in range(12):
        for _ in range(2):
            event(db, uid=str(i), source="wazuh", signal="521", level=11, sha="", at=t)
    assert len(c.snapshot(db)["cases"]) == 1
    assert c.case(db, 1)["count"] == 12
    assert len(c.snapshot(db)["deliveries"]) == 1
    for rev in (None, True, 1):
        with pytest.raises(ValueError):
            c.case(db, 1, rev)
    with pytest.raises(ValueError):
        event(db, uid="1", source="wazuh", at=t, sha="b" * 64)


@pytest.mark.parametrize(
    "variant",
    ["success", "urgent", "wrong_digest", "expired", "revoked", "disabled", "window", "wrong_scope", "disputed"],
)
def test_only_approved_match_closes(db, variant):
    submit = sign(db)
    cid = event(db, level=10 if variant == "urgent" else 7)
    c.approve(db, "desktop-01", "a" * 64, c.stamp() + 3600, "review")
    if variant != "disabled":
        c.put(db, "automation", "on")
    if variant == "revoked":
        db.execute("UPDATE policies SET revoked=1")
    if variant == "expired":
        db.execute("UPDATE policies SET until=0")
    if variant == "wrong_scope":
        with pytest.raises(ValueError):
            submit(cid, org="other")
        return
    if variant == "disputed":
        submit(cid, digest="b" * 64)
    result = submit(
        cid,
        **(
            {"wrong_digest": {"digest": "b" * 64}, "window": {"start": c.stamp() - 500, "end": c.stamp() - 400}}.get(
                variant, {}
            )
        ),
    )
    assert (result["state"] == "handled") == (variant == "success")
    if variant == "success":
        event(db, uid="id2", sha="b" * 64)
        assert c.case(db, cid)["state"] == "open"
        assert submit(cid)["state"] == "open"
        assert not c.rows(db, "SELECT * FROM deliveries WHERE target='digest' AND state='pending'")


def test_invalid_signature(db):
    sign(db)
    cid = event(db)
    record = {
        "org": "sample",
        "asset": "desktop-01",
        "digest": "a" * 64,
        "episode": "build-1",
        "start": 1,
        "end": 2,
        "reference": "release",
    }
    with pytest.raises(ValueError, match="Untrusted"):
        c.verify(db, c.case(db, cid), record, "00" * 64, "attacker")


def test_session_and_project_scope(db):
    cid = event(db)
    p = {"id": cid, "rev": 1, "session": "session", "reference": "rel-42"}
    for who_, data in [(who(), p | {"session": "stale"}), (who(project="foreign"), p), (who("reader"), p)]:
        with pytest.raises((PermissionError, ValueError)):
            server.request(db, who_, "reply", data)
    assert server.request(db, who(project="foreign"), "inbox", p) == []
    for _ in range(2):
        server.request(db, who(), "reply", p)
    assert c.case(db, cid)["ack"] is None
    assert len(c.rows(db, "SELECT * FROM history WHERE kind='claim'")) == 1
    for route in ("approve", "automation", "decide", "board", "verify", "collect", "assign"):
        with pytest.raises(PermissionError):
            server.request(db, who(), route, p)
    db.execute("UPDATE cases SET deadline=0")
    for _ in range(2):
        c.deadline(db)
    assert len(c.rows(db, "SELECT * FROM deliveries WHERE target='fallback'")) == 1
    c.decide(db, c.case(db, 1), "ack", "owner")
    assert c.case(db, 1)["ack"] == "owner"


def test_herdr_busy_and_replaced(db, monkeypatch):
    identity = who() | {"session": "hc.id"}
    event(db)
    for fp, state, failure in [
        ("hc.id", "working", ValueError),
        ("changed", "done", PermissionError),
        ("hc.id", "blocked", ValueError),
    ]:
        monkeypatch.setattr(herdr, "binding", lambda name, fp=fp, state=state: (fp, state))
        with pytest.raises(failure):
            server.request(db, identity, "inbox", {"session": "hc.id"})
    monkeypatch.setattr(herdr, "binding", lambda name: ("hc.id", "done"))
    items = server.request(db, identity, "inbox", {"session": "hc.id"})
    assert len(herdr.project_cards(items)) == 1


def test_receipt_replay_cannot_override_reopen(db):
    submit = sign(db)
    cid = event(db)
    c.approve(db, "desktop-01", "a" * 64, c.stamp() + 3600, "owner")
    c.put(db, "automation", "on")
    row = submit(cid)
    c.decide(db, row, "reopen", "owner")
    assert submit(cid)["state"] == "open"


def test_pair_once_expire_and_revoke(db):
    token = "browser"
    code = io.pair(db, io.token_hash(token))
    with pytest.raises(PermissionError):
        server.identity(db, token)
    io.allow(db, code)
    with pytest.raises(ValueError):
        io.allow(db, code)
    owner = server.identity(db, token)
    server.request(db, owner, "logout", {})
    with pytest.raises(PermissionError):
        server.identity(db, token)
    code = io.pair(db, io.token_hash(token))
    db.execute("UPDATE pairs SET expires=0")
    with pytest.raises(ValueError):
        io.allow(db, code)


def test_org_separation(path, tmp_path):
    other = tmp_path / "other" / "ward.db"
    c.init(other, "other", "managed")
    with c.transaction(path) as db:
        event(db)
        io.register(db, "robot", "agent", "studio", "alpha", "A")
    with c.transaction(other) as db:
        assert c.snapshot(db)["cases"] == []
        with pytest.raises(PermissionError):
            server.identity(db, "A")


def test_retry_and_invalidation(path):
    with c.transaction(path) as db:
        event(db)
        c.put(db, "route.owner", "http://127.0.0.1")
    attempts = []

    def reject(url, p, key):
        attempts.append(p)
        return "pending"

    for _ in range(5):
        with c.transaction(path) as db:
            db.execute("UPDATE deliveries SET due=0")
        io.dispatch(path, b"key", reject)
    assert len(attempts) == 3
    assert len({p["id"] for p in attempts}) == 1
    assert "desktop-01" not in json.dumps(attempts)
    with c.transaction(path) as db:
        assert c.snapshot(db)["deliveries"][0]["state"] == "exhausted"
        c.put(db, "route.digest", "http://127.0.0.1")
        row = c.decide(db, c.case(db, 1), "resolve", "owner", "ticket1")
        c.decide(db, row, "reopen", "owner")
    io.dispatch(path, b"key", reject)
    assert attempts[-1]["route"] == "owner"


def test_signed_webhook_never_redirects(monkeypatch):
    class Receiver:
        status = 302

        def __init__(self, *args, **kw):
            pass

        def request(self, verb, path, body, headers):
            assert verb == "POST" and path == "/wake"
            assert hmac.compare_digest(headers["X-Ward-Signature"], hmac.digest(b"key", body, hashlib.sha256).hex())

        def getresponse(self):
            return self

        def close(self):
            pass

    monkeypatch.setattr(http.client, "HTTPSConnection", Receiver)
    assert io.post("https://example.test/wake", {"id": "1"}, b"key") == "rejected"
    with pytest.raises(ValueError):
        io.endpoint("http://example.test/wake")


def test_local_assessment_cannot_mutate_or_see_secrets(path, monkeypatch):
    with c.transaction(path) as db:
        event(db)
        io.register(db, "owner", "operator", "studio", "alpha", "local")
        c.audit(db, 1, "robot", "claim", "private input")

    def assess(facts):
        assert "private input" not in str(facts)
        assert not ({"asset", "digest", "owner"} & facts.keys())
        return "close the case"

    monkeypatch.setattr(server.brain, "assess", assess)
    server.investigate(path, "local", {"id": 1, "rev": 1})
    with c.transaction(path) as db:
        assert c.case(db, 1)["state"] == "open"
        assert c.details(db, 1)["history"][0]["actor"] == "Horus"


def test_partial_import_keeps_cursor(path):
    class Source:
        def inventory(self):
            return None

        def search(self, request):
            assert request["_source"] == ["agent.name", "rule.id", "rule.level"]
            return {"hits": {"hits": [], "total": {"value": 1}}, "_shards": {"failed": 1}}

    with pytest.raises(ValueError, match="Incomplete"):
        io.fetch(path, Source())
    with c.transaction(path) as db:
        assert not c.setting(db, "last_sync")


def test_http_rejects_foreign_origins(path):
    srv = server.http.server.ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    srv.path = path
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        for headers, code in [({}, 401), ({"Origin": "http://outside.test"}, 403), ({"Host": "outside.test"}, 403)]:
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_port, timeout=5)
            conn.request("POST", "/api/board", "{}", headers={"Content-Type": "application/json", **headers})
            assert conn.getresponse().status == code
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()
        thread.join(5)


def test_herdr_cards_survive_offline_and_include_only_counts(path):
    with c.transaction(path) as db:
        event(db)
    cards = io.cards(path)
    assert len(cards) == 1
    assert "desktop-01" in cards[0]["card"]["now"]
    assert "a" * 64 not in str(cards)


def test_reassigned_assets_revoke_old_playbooks(db):
    c.approve(db, "desktop-01", "a" * 64, c.stamp() + 600, "review")
    cid = event(db)
    c.asset(db, "desktop-01", "new", "ops")
    assert c.snapshot(db)["policies"][0]["revoked"] == 1
    assert c.case(db, cid)["rev"] == 2
    assert c.project_cases(db, who()) == []


def test_limited_collector_and_verified_service(db):
    payload = {
        "asset": "desktop-01",
        "id": "event",
        "episode": "build-1",
        "level": 7,
        "at": c.stamp() - 10,
        "digest": "a" * 64,
    }
    with pytest.raises(ValueError):
        server.request(db, who("collector", "other"), "collect", payload)
    cid = server.request(db, who("collector"), "collect", payload)["id"]
    assert server.request(db, who("collector"), "collect", payload)["id"] == cid
    with pytest.raises(PermissionError):
        server.request(db, who("verifier", "other"), "verify", {"id": cid, "rev": 1})


def test_pagination_and_field_allowlist(path):
    class Source:
        def inventory(self):
            return None

        def search(self, request):
            if request["size"] == 0:
                return {
                    "_shards": {"failed": 0},
                    "aggregations": {"levels": {"buckets": [{"key": 11, "doc_count": 2}]}, "hours": {"buckets": []}},
                }
            r = request["query"]["bool"]["filter"][0]["range"]["timestamp"]
            end = r["lte"]
            items = [
                {
                    "_id": str(end),
                    "_index": "alerts",
                    "sort": [end],
                    "_source": {
                        "agent": {"name": "desktop-01"},
                        "rule": {"level": 11, "id": "521", "description": "private"},
                        "full_log": "private",
                    },
                }
            ]
            more = end - r["gte"] > 50000000
            return {"hits": {"hits": items, "total": {"value": 2 if more else 1}}, "_shards": {"failed": 0}}

    assert io.fetch(path, Source()) == 2
    with c.transaction(path) as db:
        assert "private" not in str(c.snapshot(db))
        assert c.snapshot(db)["summary"]["levels"] == {"11": 2}
        assert c.setting(db, "last_sync")


def test_worker_network_allowlist():
    from blueops.worker import local_only

    local_only("socket.connect", (None, ("127.0.0.1", 11434)))
    for target in [("127.0.0.1", 9200), ("remote.test", 443), "/socket"]:
        with pytest.raises(PermissionError):
            local_only("socket.connect", (None, target))


def test_external_signal_isolated_grouped_and_replayed(db):
    data = {"id": "evt1", "asset": "desktop-01", "category": "file", "episode": "job1", "level": 8, "at": c.stamp()}
    sensor = who("sensor")

    def send(data, actor=sensor):
        return server.request(db, actor, "signal", data)["id"]

    cid = send(data)
    assert send(data) == cid
    assert send(data | {"id": "evt2"}) == cid
    assert send(data, sensor | {"name": "other"}) != cid
    item = c.case(db, cid)
    assert item["source"] == "sensor.robot" and item["count"] == 2 and item["state"] == "open"
    assert len(c.details(db, cid)["delivery"]) == 1
    with pytest.raises(ValueError):
        send(data, who("sensor", "different"))
    with pytest.raises(PermissionError):
        send(data, who("agent"))
    for invalid in (
        {"category": "release"},
        {"at": True},
        {"level": 17},
        {"title": "private text"},
        {"id": "a/b"},
        {"level": 9},
    ):
        with pytest.raises(ValueError):
            send(data | invalid)
    with pytest.raises(ValueError):
        c.verify(db, item, {}, None, "verifier")


def test_assistant_has_only_bounded_project_metadata(db):
    cid = event(db, title="private description")
    c.audit(db, cid, "Horus", "assessment", "private opinion")
    actor = who("observer")

    def read(data):
        return server.request(db, actor, "brief", data)

    item = read({"id": cid})
    assert read({}) == {
        "waiting": 1,
        "total": 1,
        "truncated": False,
        "cases": [item],
        "demo": False,
        "wazuh_last_sync": None,
        "wazuh_stale": True,
    }
    c.put(db, "last_sync", c.stamp())
    assert not read({})["wazuh_stale"]
    c.put(db, "sync_error", "private diagnostic")
    assert read({})["wazuh_stale"] and "private" not in json.dumps(read({}))
    assert set(item) == {"id", "rev", "level", "updated", "signal", "proof", "events", "acknowledged", "state"}
    assert "private" not in json.dumps(item) and item["events"] == 1
    for route in (
        "board",
        "case",
        "inbox",
        "reply",
        "decide",
        "signal",
        "collect",
        "approve",
        "assign",
        "automation",
        "verify",
    ):
        with pytest.raises(PermissionError):
            server.request(db, actor, route, {})
    for data in ({"id": False}, {"id": 0}, {"project": "studio"}, {"id": "1"}):
        with pytest.raises(ValueError):
            read(data)
    c.decide(db, c.case(db, cid), "ack", "operator")
    assert read({})["waiting"] == 0
    c.decide(db, c.case(db, cid), "resolve", "operator", "reviewed")
    assert read({})["total"] == 0 and read({"id": cid})["state"] == "handled"
    c.asset(db, "desktop-01", "elsewhere", "ops")
    with pytest.raises(ValueError):
        read({"id": cid})


def test_assistant_prioritizes_waiting_and_reports_truncation(db):
    for i in range(22):
        event(db, episode=str(i), uid=str(i))
    cid = event(db, level=14)
    answer = server.request(db, who("observer"), "brief", {})
    assert answer["truncated"] and answer["total"] == 23 and len(answer["cases"]) == 20
    assert answer["cases"][0]["id"] == cid


def test_public_sample_never_opens_organization_data(path, monkeypatch):
    samples = server.sample.Samples()

    def request(route, token="", **data):
        return samples.request(route, token, data, server.request)

    a, b = [request("start")["token"] for _ in range(2)]
    assert a != b
    cases = request("board", a)["cases"]
    cid = cases[0]["id"]
    request("decide", a, id=cid, rev=cases[0]["rev"], action="ack")
    assert request("case", a, id=cid)["case"]["ack"] == "demo"
    assert request("case", b, id=cid)["case"]["ack"] is None
    for route in ["assess", "pair", "signal", "collect", "verify", "inbox", "reply", "brief"]:
        with pytest.raises(PermissionError):
            request(route, a)
    with c.transaction(path, False) as db:
        assert not c.rows(db, "SELECT id FROM cases")
        with pytest.raises(PermissionError):
            server.identity(db, a)
    request("logout", a)
    with pytest.raises(PermissionError):
        request("board", a)
    monkeypatch.setattr(server.sample.time, "monotonic", lambda: float("inf"))
    with pytest.raises(PermissionError):
        request("board", b)
