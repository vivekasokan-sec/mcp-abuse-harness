# Contributing

Work on a branch. Run the checks below before opening a pull request. The default branch is protected by the CI workflow in `.github/workflows/ci.yml`, which runs the same commands on Python 3.11 and 3.12.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
make verify
```

`make verify` is the same gate as CI: lint, types, tests, and the local measurement. It needs network the first time it installs the pinned reference packages.

## Scenarios

A new check is a probe module plus a YAML file.

1. Add the probe under `src/mcp_abuse_harness/probes/`, give it a `type_id`, and register it.
2. Validate every param in `validate`. The loader calls that before any network I/O.
3. Put ATLAS and OWASP ids in the YAML. If an id is not in `catalog.py`, add it in the same change, copying the official name from the current public source. Do not invent ids, and do not rename a technique.
4. Set `invokes_tools: true` if the probe calls `tools/call`. Metadata reads (`initialize`, `tools/list`) do not count.
5. Add a unit test that does not need a server, and extend the demo pair if the builtin suite should show both a fail and a pass.

## What not to add

- Shells, subprocesses, or outbound HTTP from the demo or from a probe.
- URLs, credentials, or destructive arguments in scenario files. The client rejects URLs and shell metacharacters in tool arguments.
- A jailbreak corpus. The text checks are narrow on purpose.
- Telemetry. The harness does not phone home. Do not add a call to a scanner vendor's API.

The vulnerable demo may illustrate a flaw. It may not escape its data directory or execute a command. If a change needs a new planted flaw, name it in the module docstring and add the test that shows the hardened mode does not have it.

## Reports

If you change finding text, update the example in `README.md` from a real run. Do not hand-edit a report so that it no longer matches the tool.
