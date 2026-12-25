# SPDX-License-Identifier: GPL-2.0-only
"""A bounded, in-memory workspace per visitor. This server has no organization database."""

import secrets
import sqlite3
import threading
import time

from . import adapters as io
from . import core as c
from . import signals


class Samples:
    def __init__(self):
        self.sessions = {}
        self.lock = threading.Lock()

    def request(self, route, token, data, dispatch):
        with self.lock:
            now = time.monotonic()
            for key, (expiry, db) in list(self.sessions.items()):
                if now >= expiry:
                    db.close()
                    del self.sessions[key]
            if route == "start":
                c.require(not token and not data and len(self.sessions) < 32, "Demo busy. Try again later.")
                db = sqlite3.connect(":memory:", check_same_thread=False)
                db.row_factory = sqlite3.Row
                db.executescript(c.SCHEMA)
                db.execute("PRAGMA max_page_count = 512")
                with db:
                    c.put(db, "org", "showcase")
                    c.put(db, "mode", "demo")
                    io.seed(db)
                key = secrets.token_hex(32)
                self.sessions[key] = (now + 3600, db)
                return {"token": key}
            if token not in self.sessions:
                raise PermissionError
            _, db = self.sessions[token]
            if route == "drill":
                with db:
                    c.require(not data)
                    c.asset(db, "demo-service", "training", "reviewer")
                    episode = secrets.token_hex(8)
                    for i in range(3):
                        cid = signals.receive(
                            db,
                            {"name": "trial", "project": "training"},
                            {
                                "category": "availability",
                                "asset": "demo-service",
                                "episode": episode,
                                "id": episode + str(i),
                                "level": 12,
                                "at": c.stamp(),
                            },
                        )
                    c.audit(
                        db,
                        cid,
                        "demo",
                        "drill",
                        "Three service checks failed. Review the evidence and acknowledge the case. No external messages are sent.",
                    )
                return {"id": cid}
            if route == "logout":
                db.close()
                del self.sessions[token]
                return {"ok": True}
            if route not in ("board", "case", "decide", "automation", "assign", "approve", "revoke"):
                raise PermissionError
            with db:
                return dispatch(db, {"name": "demo", "role": "operator"}, route, data)
