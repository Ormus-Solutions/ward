# Connecting monitors and assistants

Use [the operator guide](horus.md) to pair a browser and assign projects. Each integration gets a separate
one-day grant. All examples below use the synthetic lab on a separate local port. The default settings
send nothing to an external service. Verify the recipient and what data the client retains before connecting it.

## Try one complete handoff

Run these commands from the repository root. Use an unused lab name and port.

```sh
python3 -I scripts/horus.py --org lab init --mode demo
python3 -I scripts/horus.py --org lab --port 8748 serve
```

In a second terminal, issue two narrowly scoped credentials. The demo already assigns web-01 to studio.
The first command registers an event source. The second registers a read-only assistant.

```sh
python3 -I scripts/horus.py --org lab grant monitor sensor studio intake
python3 -I scripts/horus.py --org lab grant assistant observer studio desktop
sample=$(python3 -I -c 'import json,time; print(json.dumps(dict(id="job1",asset="web-01",category="availability",episode="check1",at=int(time.time()),level=7)))')
printf '%s' "$sample" | python3 -I scripts/horus.py --org lab --port 8748 signal monitor
printf '%s' "$sample" | python3 -I scripts/horus.py --org lab --port 8748 signal monitor
```

Both submissions return the same case number. Check the case in the lab. A different event ID in the
same episode increments the event count. A changed payload with the same ID is refused. Use a stable
episode for a burst and a new one for a new incident. IDs are unique per sensor. Keep identifiers free
of personal information. Route other monitoring products through a local translator that maps their event
fields to this six-field JSON body. Submit it to `POST /api/signal` with the sensor bearer token. Store
credentials outside the source tree. Use unique sensor names of up to 56 characters.

| Field | Contract |
|---|---|
| id, episode, asset | Identifiers starting with an ASCII letter or digit, up to 63 letters, digits, dots, hyphens and underscores. The asset must belong to the assigned project. |
| category | availability, backup, configuration, endpoint, file, identity or other |
| at | Unix observation time in seconds |
| level | Integer from 0 to 16. Each accepted signal opens or updates a case. |

Ward generates the title. The API refuses raw messages, extra fields, new assets and release claims. A sensor
has no authority to approve or close a case. Keep release verification on the independent signed path.
For outbound delivery, point the signed [webhook routes](horus.md#delivery-operations-and-rollback) at a
trusted broker. A broker can build an authenticated review link using the configured Ward address and
`/#case/{org}/{case}/{rev}`. Send that reference only to approved recipients. A broker must map recipients
itself. A plain chat webhook generally requires a translator for Ward's payload and signature.

## MCP for a single project

Install the optional Python SDK separately. The bridge has no database access requirement. Run it with
a dedicated account with access only to its observer credential. The local examples assume an isolated,
trusted test machine with the default credentials directory. Never grant an assistant shell access
to the Ward operator account. Use synthetic data to test a cloud client.

```sh
uv venv --python 3.13 state/mcp
uv pip install --python state/mcp/bin/python -r deploy/horus/mcp-requirements.txt -r deploy/horus/requirements.txt
state/mcp/bin/python -I tests/horus_mcp.py
```

For a trusted local stdio host, configure the following command with absolute paths. A host such as
[Claude Code](https://code.claude.com/docs/en/mcp) can launch a stdio server. Use a private local configuration.

```sh
"$PWD/state/mcp/bin/python" -I "$PWD/scripts/ward_mcp.py" --port 8748 --credential "$HOME/.credentials/ormus-ward/horus/lab/assistant.json"
```

Ask which cases still need review, whether collection is stale and what changed in case 2.
`ward_inbox` returns project totals, collection freshness and up to 20 open cases with unclaimed items
first. `ward_case` reads one current case, including handled cases. Only structured status, rule or
category, level, event count, time, case number, revision and proof travel. Machine names, notes,
model assessments, hashes and raw logs stay out of both tools. The bridge cannot reply or take decisions.
Use separate, explicitly enrolled Herdr agents for project acknowledgements.

### Streamable HTTP

The HTTP option is for a trusted, authenticated gateway on the same host. Create a separate random key
for each gateway in a private directory. The gateway reads this key from protected storage. Never use the
observer credential for gateway authentication.

```sh
key="$HOME/.credentials/ormus-ward/horus/lab/gateway.key"
python3 -I -c 'import os,secrets,sys; os.umask(0o077); open(sys.argv[1],"x").write(secrets.token_hex(32))' "$key"
state/mcp/bin/python -I scripts/ward_mcp.py --port 8748 --http 8750 --gateway-key "$key" --credential "$HOME/.credentials/ormus-ward/horus/lab/assistant.json"
```

The local upstream is `http://127.0.0.1:8750/mcp`. Use the matching Host, no browser Origin, and the
gateway's key as a bearer secret. Ward checks the observer grant on every tool call. Isolate each
project behind its own gateway identity and authorization policy. Keep the HTTP port and Ward API private.

[ChatGPT's remote MCP setup](https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt)
requires an approved remote connection or supported secure tunnel. A deployment must supply workspace
access controls and authenticated routing to this local upstream. This repository does not provision
a public endpoint, OAuth service, tunnel, cloud workspace or subscription. Confirm recipient scope,
logging, identity mapping and revocation in a test workspace before allowing any customer data.

Revoke the grants when finished. Stop the test processes in their terminals. Restart a bridge with a
fresh credential after rotation. Revocation takes effect at the next tool call.

```sh
python3 -I scripts/horus.py --org lab revoke assistant
python3 -I scripts/horus.py --org lab revoke monitor
```
