# SPDX-License-Identifier: GPL-2.0-only
"""Bounded local-only assessments, never used as policy inputs."""

import json
import os
import re
import subprocess
import tempfile
from pathlib import Path


def assess(facts):
    python = Path(os.environ.get("HORUS_HERMES_PYTHON", Path.home() / ".hermes/hermes-agent/venv/bin/python"))
    model = os.environ.get("HORUS_MODEL", "llama3.2:3b")
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,96}", model) or "cloud" in model.lower():
        raise ValueError("Use a local model")
    with tempfile.TemporaryDirectory() as tmp:
        env = {
            "HOME": tmp,
            "HERMES_HOME": tmp + "/.hermes",
            "PATH": "/usr/bin:/bin",
            "HF_HUB_OFFLINE": "1",
            "NO_PROXY": "*",
            "DO_NOT_TRACK": "1",
            "LANG": "C.UTF-8",
        }
        result = subprocess.run(
            [str(python), "-I", str(Path(__file__).with_name("worker.py").resolve())],
            cwd=tmp,
            env=env,
            capture_output=True,
            text=True,
            timeout=90,
            input=json.dumps({"facts": facts, "model": model}),
            check=True,
        )
        return json.loads(result.stdout.strip().splitlines()[-1])["analysis"]
