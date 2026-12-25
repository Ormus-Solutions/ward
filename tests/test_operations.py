# SPDX-License-Identifier: GPL-2.0-only
"""Operational acceptance checks. Synthetic data and one local HTTP sink."""

import hmac
import json
import sys
import threading
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from blueops import adapters as io
from blueops import core as c
from blueops import operations as op
from blueops import server


@pytest.fixture
def lab(tmp_path, monkeypatch):
    path = tmp_path / "office" / "ward.db"
    clock = [1800000000]
    monkeypatch.setattr(c, "stamp", lambda: clock[0])
    c.init(path, "office")
    with c.transaction(path) as db:
        c.asset(db, "app-01", "studio", "operations")
        io.register(db, "source", "sensor", "studio", "desk", "source-token")
        io.register(db, "reviewer", "operator", "desk", "browser", "browser-token")
    return path, clock


def test_missing_heartbeat_needs_recovery(lab):
    path, clock = lab
    with c.transaction(path) as db:
        who = server.identity(db, "source-token")
        op.configure(db, "app-01", 30)
        with pytest.raises(ValueError):
            server.request(db, {**who, "project": "other"}, "heartbeat", {"asset": "app-01"})
        assert not op.status(db)["ok"]
        clock[0] += 31
        op.sweep(db)
        op.sweep(db)
        assert len(c.snapshot(db)["cases"]) == 1
        with pytest.raises(ValueError):
            c.decide(db, c.case(db, 1), "resolve", "owner", "test")
        server.request(db, who, "heartbeat", {"asset": "app-01"})
        c.decide(db, c.case(db, 1), "resolve", "owner", "recovered")
        clock[0] += 31
        server.request(db, who, "heartbeat", {"asset": "app-01"})
        assert c.case(db, 2)["state"] == "open"
        assert not op.monitors(db)[0]["incident"]


def test_follow_flags_stale_source_without_counting_old_alerts_twice(lab):
    path, clock = lab
    source = path.parent / "summary.json"

    def iso():
        return datetime.fromtimestamp(clock[0], tz=UTC).isoformat()

    data = {
        "updated": iso(),
        "day": [{"rule": "521", "agents": ["app-01"], "count": 12, "last": iso(), "level": 11, "text": "do not copy"}],
    }
    source.write_text(json.dumps(data))
    with c.transaction(path) as db:
        c.put(db, "job.digest", "on")
    op.follow(path, source)
    op.follow(path, source)
    clock[0] += 1201
    with pytest.raises(ValueError):
        op.follow(path, source)
    with c.transaction(path) as db:
        op.sweep(db)
        op.sweep(db)
        assert c.case(db, 1)["count"] == 1
        assert "do not copy" not in json.dumps(c.details(db, 1))
        assert len(c.snapshot(db)["cases"]) == 2
        assert c.case(db, 2)["signal"] == "feed"
        assert "Alert summary is stale" in op.status(db)["gaps"]
        with pytest.raises(ValueError):
            c.decide(db, c.case(db, 2), "resolve", "owner", "ref")
    data["updated"] = iso()
    source.write_text(json.dumps(data))
    op.follow(path, source)
    with c.transaction(path) as db:
        c.decide(db, c.case(db, 2), "resolve", "owner", "ref")
        assert c.case(db, 1)["count"] == 1


def test_monitor_delivery_and_human_outcome(lab):
    path, clock = lab
    receipts = []
    key = b"q" * 32

    class Sink(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            assert hmac.compare_digest(hmac.digest(key, raw, "sha256").hex(), self.headers["X-Ward-Signature"])
            data = json.loads(raw)
            assert set(data) == {"org", "case", "rev", "route", "at", "id"}
            assert data["id"] == self.headers["Idempotency-Key"]
            receipts.append(data)
            self.send_response(503 if len(receipts) == 1 else 204)
            self.end_headers()

    with HTTPServer(("127.0.0.1", 0), Sink) as sink:
        t = threading.Thread(target=sink.serve_forever, daemon=True)
        t.start()
        try:
            with c.transaction(path) as db:
                for name in ("owner", "fallback", "digest"):
                    c.put(db, "route." + name, f"http://127.0.0.1:{sink.server_port}/notice")
                payload = {
                    "asset": "app-01",
                    "id": "obs1",
                    "category": "identity",
                    "episode": "event",
                    "at": clock[0],
                    "level": 12,
                }
                source = server.identity(db, "source-token")
                for uid in ("obs1", "obs1", "obs2"):
                    server.request(db, source, "signal", {**payload, "id": uid})
                assert c.case(db, 1)["count"] == 2
            assert io.dispatch(path, key)
            assert not io.dispatch(path, key)
            clock[0] += 31
            assert io.dispatch(path, key)
            assert receipts[0]["id"] == receipts[1]["id"]
            clock[0] += 870
            with c.transaction(path) as db:
                op.sweep(db)
            assert io.dispatch(path, key)
            with c.transaction(path) as db:
                server.request(db, source, "signal", {**payload, "id": "obs3"})
                op.sweep(db)
                assert len(c.details(db, 1)["delivery"]) == 2
                who = server.identity(db, "browser-token")
                server.request(db, who, "decide", {"id": 1, "rev": 3, "action": "ack"})
                server.request(db, who, "decide", {"id": 1, "rev": 3, "action": "resolve", "reference": "record-11"})
            assert io.dispatch(path, key)
            assert not io.dispatch(path, key)
            assert [x["route"] for x in receipts] == ["owner", "owner", "fallback", "digest"]
            with c.transaction(path, False) as db:
                assert c.case(db, 1)["state"] == "handled"
                assert all(d["state"] == "sent" for d in c.details(db, 1)["delivery"])
        finally:
            sink.shutdown()
            t.join()
