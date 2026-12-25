# Contributing

## The gate

Run it before you open a pull request. It needs [uv](https://docs.astral.sh/uv/).

```sh
bash scripts/check.sh
```

It runs the Python tests in `tests/` on synthetic data. It starts no Hermes, Ollama or Wazuh.
A change is ready when the gate passes on the commit you propose. The README's Development
section lists the optional MCP and browser tests.

## Changes

- Keep a change small, and add a test for a fix or a new behavior.
- Use synthetic data in tests, examples and screenshots. Keep real logs, private keys,
  credentials, machine names and case exports out of Git.
- Write commit subjects as `type(scope): summary`, for example `fix(wazuh): refuse a redirect`.
- Contributions are accepted under the repository's license, [GPL-2.0-only](LICENSE).
