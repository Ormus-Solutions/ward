# Ormus Ward

[Guía en español](docs/inicio.md) · [Operator guide](docs/horus.md) · [Connect Wazuh](docs/wazuh.md) · [Project integrations](docs/connections.md)

Ward turns incoming security alerts into cases. An operator can see which signals belong together,
who acknowledged the case, what evidence changed and whether a backup responder was notified.
Horus can review selected facts using a local Hermes installation and Ollama.

It is for an operator or a small team that hosts its own machines. Ward runs from a checkout
on one Linux host, listens on loopback only and keeps its cases in a local SQLite file.

## Try it locally

With [uv](https://docs.astral.sh/uv/) installed, clone the repository and start the sample.

```sh
git clone https://github.com/Ormus-Solutions/ward.git
cd ward
uv run ward.py
```

The server prints its address and stays in the foreground. Without arguments it uses port 18768.
This is a first run on a free port. The first three lines are from uv and show on the
first run only.

```console
$ uv run ward.py --port 0 sample
Downloading cryptography (4.7MiB)
 Downloaded cryptography
Installed 3 packages in 8ms
Ward · http://127.0.0.1:46399
```

Open [Ward on this computer](http://127.0.0.1:18768/) and choose **Run alert drill**.
Three synthetic service checks become a single case. Acknowledge it, inspect the timeline,
resolve it with the example reference `test-01` and find it under **Handled**.
The demo needs no account. It uses a private, one-hour in-memory session and sends no alerts.
Stop it with Ctrl+C. If the port is busy, `uv run ward.py --port 0 sample` prints a free address.

![Three service alerts grouped into one synthetic case](docs/alert-drill.png)

## Run the full application

Use Linux and Python 3.12 or newer. The saved workspace is separate from the sample.
Use a unique organization name and an isolated host for each deployment.

```sh
python3 -m venv .venv
. .venv/bin/activate
python3 -m pip install -r deploy/horus/requirements.txt
python3 -I scripts/horus.py --org sandbox init
python3 -I scripts/horus.py --org sandbox --port 8766 run
```

Open [the saved workspace](http://127.0.0.1:8766/). On the same host, activate the virtual environment
in another terminal and run the approval command shown by your own browser. This grants that tab
operator access for 12 hours. Keep the listener on loopback.
If port 8766 is busy, `run` exits with an error. Put another number after `--port`, or `--port 0`
for a free port, and open the address that Ward prints.

A new workspace starts empty. Try the [missed check-in exercise](docs/operations.md)
with a separate organization and port, or [connect a Wazuh indexer](docs/wazuh.md).
The operator controls what runs.

| Capability | Enable it |
| --- | --- |
| Local case history, decisions and escalation deadlines | `run` |
| Read-only Wazuh collection and optional inventory | Configure the reader and use `run --wazuh` |
| Advisory local assessments | Configure [Hermes and Ollama](docs/horus.md) and add `--review` |
| Primary, fallback and outcome notifications | Configure [signed webhook routes](docs/horus.md#delivery-operations-and-rollback) and add `--deliver` |
| Herdr inbox, project acknowledgments and read-only MCP | [Create scoped grants](docs/connections.md) |
| Narrow automatic closure | [Verify signed release evidence](docs/horus.md#project-handoff-and-api) against an approved playbook |

Flags can be combined. Run `python3 -I scripts/horus.py --org sandbox health` to see coverage gaps.
A running server alone provides no staffed response. Agree on who answers, the expected response time
and the backup path. Test those arrangements before relying on them.

## Limits

- Ward listens on 127.0.0.1 only. It has no TLS and no user accounts. A browser gets operator
  access for 12 hours through a pairing code that you approve on the host.
- Ward records alerts and human decisions. It does not block, isolate or change anything on
  a machine or in Wazuh.
- Nothing is sent by default. Notifications go only to the signed webhook routes you configure.
  There is no built-in mail or chat sender.
- The Wazuh reader imports alerts of level 10 and higher as cases. Lower levels are counted only.
- Horus assessments are advisory and need your own Hermes and Ollama. Neither is included.
- There is no package and no release. Ward runs from a checkout, on Linux with Python 3.12 or newer.
- There is no automatic purge and no tamper-proof archive of cases.
- The gate runs the Python tests on synthetic data. It starts no Wazuh, Hermes or Ollama, and
  the browser tests are not part of it.

To report a security problem, see [SECURITY.md](SECURITY.md).

## Development

```sh
uv run --no-project --with pytest --with cryptography python -m pytest -q tests
uv run --no-project --with-requirements deploy/horus/mcp-requirements.txt --with cryptography python -I tests/horus_mcp.py
```

For the browser tests, activate the Python virtual environment above. Install Playwright in a
local Node environment, install its Chromium browser and run `node tests/ward-access.cjs` and
`node tests/horus-browser.cjs`. Set CHROMIUM to use a particular browser executable.
Test data is synthetic. Keep real logs, private keys, credentials and case exports out of Git.

## License

Ward and Horus application code is licensed under the [GNU General Public License version 2 only](LICENSE)
(SPDX `GPL-2.0-only`), following the [Wazuh core license](https://github.com/wazuh/wazuh/blob/v4.14.11/LICENSE).
The [bundled fonts](scripts/blueops/web/vendor/ormus/fonts) retain their SIL Open Font Licenses.
Wazuh, Hermes, Ollama, model weights and Herdr are external integrations with their own terms.
