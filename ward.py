# /// script
# requires-python = ">=3.12"
# dependencies = ["cryptography>=42"]
# ///
# SPDX-License-Identifier: GPL-2.0-only
"""Start the sample by default, or forward arguments to the complete Ward CLI."""

import os
import sys
from pathlib import Path

if __name__ == "__main__":
    cli = Path(__file__).resolve().parent / "scripts" / "horus.py"
    args = sys.argv[1:] or ["--port", "18768", "sample"]
    os.execv(sys.executable, [sys.executable, "-I", str(cli), *args])
