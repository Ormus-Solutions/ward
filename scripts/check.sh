#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# The gate: the Python tests, on synthetic data. Needs uv. Starts no Hermes, Ollama or Wazuh.
set -euo pipefail
cd "$(dirname "$0")/.."
uv run --no-project --with pytest --with cryptography python -m pytest -q -p no:cacheprovider tests "$@"
