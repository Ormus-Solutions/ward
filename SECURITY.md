# Security

## What Ward does on your machine

- The server listens on 127.0.0.1 only and answers only requests whose Host header is
  `localhost` or `127.0.0.1` with its own port.
- A saved workspace is a SQLite file under `~/.local/state/ormus-ward/horus/ORG`
  (`HORUS_ROOT` changes the parent). Grants and keys are files under `~/.credentials/ormus-ward`
  (`WARD_CRED` changes it). The command line sets umask 077 before it writes.
- The sample keeps its sessions in memory and opens no saved workspace.
- Ward connects out only to what you configure: the Wazuh reader, the signed webhook routes
  and a loopback Ollama for Horus. With the default settings it connects to nothing.

## What counts

- A request that reads or changes a case without a paired browser or a valid grant.
- A grant that reaches an asset or a case outside its project.
- A token, a webhook key or a reader password that shows in any output, log or response.
- A Horus worker that connects to anything other than the loopback Ollama.

The cases Ward does not cover are listed under "Limits" in the [README](README.md); those are not reports.

## How to report

Do not put the detail in a public issue.

If the Security tab of this repository shows "Report a vulnerability", use it. If it does not,
open an issue that says only that you have a security report, with no detail, and wait for a
private channel.

Never send real logs, real machine names or a real case export. Rebuild the case with synthetic
data, as the tests do.

## Versions

There are no releases. A fix lands on `main`.
