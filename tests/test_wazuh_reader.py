# SPDX-License-Identifier: GPL-2.0-only
"""Exercise the portable reader against a disposable HTTPS fixture with invented data."""

import base64
import ipaddress
import json
import secrets
import ssl
import sys
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from blueops import adapters, core, wazuh


@pytest.fixture
def reader(tmp_path, monkeypatch):
    monkeypatch.setenv("WARD_CRED", str(tmp_path))
    folder = tmp_path / "horus" / "trial" / "wazuh"
    folder.mkdir(mode=0o700, parents=True)
    now = datetime.now(UTC)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(minutes=30))
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    private = folder / "fixture.key"
    private.write_bytes(key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    users = {}
    for role in ("indexer", "manager"):
        pw = secrets.token_urlsafe(20)
        pwfile = folder / f"{role}.txt"
        pwfile.touch(mode=0o600)
        pwfile.write_text(pw)
        users[role] = "Basic " + base64.b64encode(f"{role}:{pw}".encode()).decode()
        (folder / f"{role}-ca.pem").write_bytes(cert.public_bytes(pem))
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def respond(self, data):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(data if isinstance(data, bytes) else json.dumps(data).encode())

        def do_POST(self):
            if self.path == "/security/user/authenticate?raw=true":
                assert self.headers["Authorization"] == users["manager"]
                calls.append("authenticate")
                return self.respond(b"fixture")
            assert self.path == "/wazuh-alerts-*/_search"
            assert self.headers["Authorization"] == users["indexer"]
            query = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            if query["size"] == 0:
                calls.append("summary")
                return self.respond(
                    {"_shards": {"failed": 0}, "aggregations": {"levels": {"buckets": []}, "hours": {"buckets": []}}}
                )
            calls.append("search")
            assert query["_source"] == ["agent.name", "rule.id", "rule.level"]
            row = {
                "_index": "fixture",
                "_id": "event1",
                "sort": [int(now.timestamp()) * 1000],
                "_source": {"agent": {"name": "api-01"}, "rule": {"id": "1001", "level": 12}, "full_log": "excluded"},
            }
            self.respond({"_shards": {"failed": 0}, "hits": {"total": {"value": 1}, "hits": [row]}})

        def do_GET(self):
            assert self.headers["Authorization"] == "Bearer fixture"
            assert self.path.startswith("/agents?select=id,name,status&")
            calls.append("inventory")
            self.respond(
                {
                    "error": 0,
                    "data": {"total_affected_items": 1, "affected_items": [{"name": "api-01", "status": "active"}]},
                }
            )

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(folder / "indexer-ca.pem", private)
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        config = {k: {"url": f"https://127.0.0.1:{server.server_port}", "username": k} for k in users}
        (folder / "config.json").write_text(json.dumps(config))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield folder, calls
        finally:
            server.shutdown()
            thread.join()


def test_verified_reader_replay_and_inventory(reader, tmp_path):
    _, calls = reader
    path = tmp_path / "trial" / "ward.db"
    core.init(path, "trial")
    for _ in range(2):
        assert adapters.sync(path) == 1
    assert calls == ["search", "summary", "authenticate", "inventory"] * 2
    with core.transaction(path) as db:
        board = core.snapshot(db)
        assert board["fleet_sync"] and board["assets"][0]["health"] == "active"
        assert len(board["cases"]) == 1 and board["cases"][0]["count"] == 1
        assert "excluded" not in json.dumps(core.details(db, 1))


def test_rejects_untrusted_server_and_exposed_secret(reader):
    root, calls = reader
    (root / "indexer-ca.pem").unlink()
    with pytest.raises(ssl.SSLCertVerificationError):
        wazuh.Wazuh("trial").search({})
    (root / "indexer.txt").chmod(0o644)
    with pytest.raises(ValueError, match="owner-only"):
        wazuh.Wazuh("trial")
    with pytest.raises(ValueError):
        wazuh.Wazuh("other")
    with pytest.raises(ValueError, match="HTTPS"):
        wazuh.Endpoint(root, {"url": "http://example.invalid"}, "indexer")
    assert not calls
