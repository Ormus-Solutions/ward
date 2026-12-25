# Ormus Ward and Horus

Ward keeps cases, decisions and delivery receipts in a local SQLite database. Horus is a restricted Hermes worker.
Horus can add an assessment. Only a human reviewer or the signed release policy can resolve a case.

## Try the demo

Run `python3 -I scripts/horus.py --port 8747 sample` and open http://127.0.0.1:8747.
Each new browser session gets its own synthetic in-memory database for one hour. Reloading the tab
keeps the session. End session discards it. Up to 32 sessions can run at once. This command never
opens a saved organization or runs a model, collector, delivery worker or external integration.

## Launch a saved workspace

For continuous operation, follow [Running Ward continuously](operations.md). Start with the missed check-in test.

Use Python 3.12 or newer with the dependency in `deploy/horus/requirements.txt`. Use a virtual environment as shown in the [quick start](../README.md).
Run commands from the repository root.

```sh
python3 -I scripts/horus.py --org demo init --mode demo
python3 -I scripts/horus.py --org demo --port 8748 serve
```

Open http://127.0.0.1:8748 and select **Request pairing**. Run the command shown in your own browser on
the Ward host from this checkout. The code expires in three minutes. A successful pairing gives that tab
operator access for 12 hours. End session revokes the browser identity. No existing Wazuh account changes.
Pair only with your own service and verify the address before entering anything. Keep the Python HTTP server on loopback. The intended
boundary is a trusted operator machine. Do not expose it on a public interface or operate customer environments
under the same OS user. Use isolated hosts or VMs with separate accounts, secrets, networks, ports and storage.
The local pairing code is a browser confirmation, not enterprise identity management.

## Operating modes

- The demo is synthetic. It has disposable signing keys and includes conflicting evidence, a verified match,
  an acknowledged case and grouped alerts. It refuses live Wazuh sync.
- Self-hosted installations run the collector, intelligence and decisions locally.
- Managed installations use the same code with a separately operated instance per customer. Set the mode
  at initialization with `--mode managed`. The flag labels the installation. The operator must supply isolated
  hosting, a roster, delivery routes, retention settings outside the application and contracted escalation
  coverage. The flag cannot create that infrastructure.

See [Connect Wazuh](wazuh.md) for read-only collection.

The Overview reads 24 hours of aggregate counts. Critical starts at 15, High at 12, Medium at 7 and Low at 0.
The case queue imports levels 10 and higher. Its threshold is deliberately lower than High. Cases persist across
the daily boundary. The collector groups by organization, asset, rule and half-hour bucket. It requests
only IDs, times, rule numbers, levels and agent names.
The first sync reads 24 hours. Subsequent runs overlap by an hour. A late event outside that overlap requires
a separate backfill. Full result windows split by time. Missing shards and oversized windows stop the cursor.
A reader can inspect the source state through `report` and the UI.

## Daily review

Overview groups the work that needs a decision, cases already claimed, and recent outcomes. Select a row
to check the evidence. A local Horus review can run while you inspect other cases. A changed revision
invalidates an earlier assessment. The same case can be shared with **Copy link**. A link includes the
workspace, case number and revision. Recipients need their own pairing and the same local address. Check
the current revision before acting.

In **Connections**, choose **Off**, **Level 10+** or **All reviews**. With browser permission, a background
tab combines new cases, higher levels, changed verification and reopened cases into one generic desktop
notification per check. Extra events alone stay quiet. The choice expires with this page. Polling runs
at 15-second intervals for saved workspaces and one minute for the sample and can pause when a dialog is open, search is focused, or the browser suspends the
tab. Use the delivery worker and independent monitoring for staffed escalation. Connections also shows
the configured broker routes, active grants and recent failed or uncertain deliveries. A grant alone
does not prove that a client is running.

## Decisions and evidence

**Cases** shows a case timeline, evidence and delivery attempts. Acknowledging a case accepts human responsibility.
To record a resolution, provide the identifier of the independent evidence you reviewed. A manual reference
is an operator assertion. Ward cannot check an external ticket automatically. Exported JSON contains confidential
case data. Keep it inside the organization. **Handled** allows reopening. A human reopening prevents further
automatic closure of that case. New evidence invalidates older decisions and pending resolution notices.
**Coverage** maps assets to projects and owners. Reassigning a project revokes its asset playbooks.
**Agents** shows registered service identities and missing assignments. **Activity** shows the last 200 entries.
The complete case history remains in its timeline.

Horus uses the local Hermes installation and Ollama through the loopback OpenAI-compatible endpoint.
Set HORUS_HERMES_PYTHON for the interpreter with the Hermes package installed and HORUS_MODEL for an installed
local model. The defaults are the standard Hermes venv and llama3.2:3b. A worker runs with a temporary home,
no inherited model credentials, no tools and no provider fallback. A Python audit hook limits socket connections
to loopback Ollama. Use OS-level isolation and a local-only Ollama deployment for a hard egress boundary.
The worker receives a reduced set of facts, counts and prior outcomes. It sees neither the original log nor
the project agent's free text. Answers are advisory. The UI labels older assessments through the timeline.

```sh
python3 -I scripts/horus.py --org lab review --limit 3
python3 -I scripts/horus.py --org lab cards
```

The cards command emits up to six pinned cases as JSON.

## Project handoff and API

The optional Herdr integration expects the hc executable at ~/.local/bin/hc. Use an explicit project assignment. Run `bind` only for an opted-in, named, live Herdr Core terminal.
The following example uses a separate lab organization and example machine. Start its server on the matching port.

```sh
python3 -I scripts/horus.py --org lab init
python3 -I scripts/horus.py --org lab assign buildbox studio owner
python3 -I scripts/horus.py --org lab bind studio-agent studio
python3 -I scripts/horus.py --org lab inbox studio-agent --cards
python3 -I scripts/horus.py --org lab reply studio-agent 1 1 --reference build-22
python3 -I scripts/horus.py --org lab revoke studio-agent
```

Herdr checks use terminal.list only. The fingerprint covers the terminal, workspace, process and app identity.
If the foreground process changes, recheck the new occupant and revoke and bind again. A busy session's inbox
stays queued until an idle or done state. An agent can pull the inbox at a safe point or use the JSON card
feed in its standup. No keystrokes or automatic prompt submission. A reply never counts as human acknowledgement.
The two numbers in a reply are the case ID and current revision. An agent can supply an identifier only.

For other integrations use `grant NAME ROLE PROJECT SESSION`. The local client reads its one-day bearer token
from a mode-600 file in `$WARD_CRED/horus/ORG/NAME.json`. WARD_CRED defaults to `~/.credentials/ormus-ward`.
Use a distinct principal per client. Revoke before reissuing a name. A recipient gets only its credential through
a protected channel. The local CLI assumes a trusted operator. Do not grant agents shell access to the service account.

Clients POST JSON with a bearer header to /api/ROUTE on the local instance. Keep tokens out of command arguments.
Reader has organization-wide access. Use it only for trusted operators.

| Role | Routes | Body |
|---|---|---|
| reader | board, case | Empty object or numeric id |
| agent | inbox, reply | session, plus id and rev for a reply, optional reference |
| collector | collect | id, asset, episode, at, level, digest |
| verifier | verify | id, rev, record, signature |
| sensor | heartbeat | asset |
| sensor | signal | id, asset, category, episode, at, level |
| observer | brief | Empty object or numeric id |

See [Connecting monitors and assistants](connections.md) for monitor events, the optional MCP bridge,
client setup and testing.

For a release, use an independent collector and a separate trusted signing pipeline. The collector submits
a unique identifier, asset alias, release episode, Unix observation time in seconds, integer level and lowercase
SHA-256 digest. It cannot submit other projects' assets. The lab CLI accepts JSON on stdin for
`collect NAME` and `verify NAME`. The dashboard's Playbooks tab binds a reviewed digest to a machine for up to
30 days. Enable automation only after testing both matching and mismatched evidence. It starts off.

Use `trust PUBLIC_KEY_HEX` for an Ed25519 raw public key. This revokes existing policies and turns automation off.
Keep the private key outside Ward. Record fields must exactly match the following example, replacing the sample values.

```json
{"org":"lab","asset":"buildbox","episode":"build-22","digest":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","start":1800000000,"end":1800000600,"reference":"deploy-22"}
```

The independent release pipeline signs the canonical record. In Python, use
`private_key.sign(json.dumps(record,sort_keys=True,separators=(",",":")).encode()).hex()`.
The record's release window must be positive and at most one hour. Submit the signature and the record together.
The deployment record, observations and active approval must agree. Level 10+, prior conflict, expired approvals,
manual reopen and missing evidence prevent automatic resolution. Native Wazuh cases remain human-reviewed.
The collector identity must belong to an independent monitor, never to the agent whose work is under review.

## Delivery, operations and rollback

`watch` checks deadlines every five seconds. It queues a fallback after 15 minutes without human acknowledgement.
An operator can configure `route owner URL`, `route fallback URL` and `route digest URL` after confirming the
recipient. Use HTTPS or loopback HTTP. Set a target to `off` to stop new attempts. Pending entries may be delivered
when enabling a route. Inspect the queue first. Each POST includes the organization, case number, revision,
route, time and stable delivery ID. Only a locator travels. Require a current revision before acting. Verify
X-Ward-Signature as the lowercase hex HMAC-SHA256 of the body with the instance's private webhook.key,
reject stale timestamps and deduplicate by Idempotency-Key. This key is for a single trusted notification broker.
Delivery is separate from human acceptance. Ward retries explicit 429 and 503 refusals up to three total attempts.
Ambiguous connections are recorded as uncertain and need manual reconciliation. No external delivery is enabled
by default. A managed deployment needs a separate health monitor outside the Ward host.

Back up the per-instance SQLite database under ~/.local/state/ormus-ward/horus/ORG with the SQLite backup API.
Set HORUS_ROOT to change the parent directory. Keep the database private. Restore into an isolated instance
with routes disabled and invalidate identities before resuming operations. This version has no automatic purge
or tamper-proof archive. Check storage and retention obligations before collecting customer data.
