# SPDX-License-Identifier: GPL-2.0-only
"""Read a single organization's alert index and optional inventory over verified HTTPS."""

import base64
import http.client
import json
import os
import ssl
import stat
from pathlib import Path
from urllib.parse import urlsplit

from .core import canonical, label, require


class Endpoint:
    def __init__(self, root, config, name):
        url = urlsplit(config["url"])
        require(
            url.scheme == "https"
            and url.hostname
            and url.username is None
            and url.password is None
            and not url.query
            and not url.fragment
            and url.path in ("", "/"),
            "Expected an HTTPS origin",
        )
        user = config["username"]
        require(isinstance(user, str) and user and ":" not in user, "Reader username missing")
        path = root / (name + ".txt")
        info = path.lstat()
        require(
            stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and not info.st_mode & 0o077,
            "Use an owner-only password file",
        )
        password = path.read_text().rstrip("\r\n")
        require(password, "Reader password missing")
        self.auth = "Basic " + base64.b64encode((user + ":" + password).encode()).decode("ascii")
        self.host = url.hostname
        self.port = url.port or 443
        ca = root / (name + "-ca.pem")
        self.context = ssl.create_default_context(cafile=str(ca) if ca.exists() else None)

    def request(self, method, path, *, body=None, token=None):
        headers = {"Authorization": self.auth if token is None else "Bearer " + token}
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=15, context=self.context)
        try:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            require(response.status == 200, "Wazuh reader request failed")
            data = response.read(16 * 1024 * 1024 + 1)
            require(len(data) <= 16 * 1024 * 1024, "Wazuh response too large")
            return data
        finally:
            conn.close()


class Wazuh:
    def __init__(self, org):
        root = (
            Path(os.environ.get("WARD_CRED", Path.home() / ".credentials/ormus-ward")) / "horus" / label(org) / "wazuh"
        )
        require(
            root.is_dir() and root.stat().st_uid == os.getuid() and not root.stat().st_mode & 0o077,
            "Configure a private Wazuh reader directory. See docs/wazuh.md",
        )
        config = json.loads((root / "config.json").read_text())
        self.indexer = Endpoint(root, config["indexer"], "indexer")
        self.manager = Endpoint(root, config["manager"], "manager") if "manager" in config else None

    def search(self, query):
        return json.loads(self.indexer.request("POST", "/wazuh-alerts-*/_search", body=canonical(query)))

    def inventory(self):
        if self.manager is None:
            return None
        token = self.manager.request("POST", "/security/user/authenticate?raw=true").decode("ascii").strip()
        require(token, "Manager authentication failed")
        agents = {}
        total = None
        while total is None or len(agents) < total:
            route = f"/agents?select=id,name,status&limit=500&offset={len(agents)}&sort=id"
            result = json.loads(self.manager.request("GET", route, token=token))
            data = result["data"]
            count = data["total_affected_items"]
            require(
                result.get("error") == 0
                and not data.get("total_failed_items")
                and 0 <= count <= 100000
                and total in (None, count),
                "Incomplete inventory",
            )
            total = count
            require(data["affected_items"] or not total, "Incomplete inventory")
            for row in data["affected_items"]:
                name = label(row["name"])
                require(name not in agents, "Duplicate machine name in inventory")
                agents[name] = {"machine": name, "status": label(row["status"])}
            require(len(agents) <= total, "Inconsistent inventory")
        return list(agents.values())
