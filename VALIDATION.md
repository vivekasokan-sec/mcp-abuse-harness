# Validation

Date of this run: 2026-12-15.

## Test lab

To validate this tool, Vivek A built a 3-machine lab: viveka-lab (Ubuntu 24.04.5 client), VIVEKA-WEB (poisoned MCP server, container `viveka-web`) and VIVEKA-CL1 (hardened MCP server, container `viveka-cl1`). Versions, the topology diagram, and the rebuild steps are in [docs/lab-setup.md](docs/lab-setup.md).

The harness on viveka-lab opens a loopback HTTP connection to each server and runs scripted scenarios. Reference servers are unmodified public packages, pinned, installed into a temporary virtualenv at verify time, and bound to 127.0.0.1. Their tools are listed and not called. Results for that set are aggregate: this file does not call any of them vulnerable.

| Name | Role | What the run showed |
| --- | --- | --- |
| viveka-lab | Client and host for the reference processes, the quote process, and the miss process. | Collected the counts below. |
| VIVEKA-WEB | Poisoned notes server. | Every builtin scenario failed. |
| VIVEKA-CL1 | Hardened notes server. | No findings. |

## Environment

- Host OS: Ubuntu 24.04.5 LTS. Harness Python: 3.12.3. Package version: 0.2.0.
- Demo image: `python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34`.
- Reference pins, MIT licensed, downloaded at verify time, not vendored: `mcp-server-time==2026.12.5`, `mcp-server-git==2026.12.11`, `mcp-server-fetch==2026.12.11`.
- Git server flag: `--repository` pointed at a new empty repository created for the run.
- Fetch server was not given `--allow-private-ips`. Its fetch tool was not called.
- Protocol spoken by the harness: MCP streamable HTTP, revision 2025-11-25.

## Commands

From the repository root, with the virtualenv activated:

```bash
make verify
```

That runs ruff, mypy, pytest, then:

```bash
python -m mcp_abuse_harness.validation --check
```

The measurement program is `src/mcp_abuse_harness/validation/run.py`. It starts VIVEKA-WEB and VIVEKA-CL1 in-process, starts `viveka-quote` and `viveka-miss` in-process, installs the three pins into `$TMPDIR/viveka-validation-venv`, and runs the scenarios below. `--check` exits 1 if the JSON disagrees with `docs/validation/expected.json` or if the sentences in this file and the README are missing.

Container check, after `docker compose up --build -d`:

```bash
mcp-abuse-harness run --target http://127.0.0.1:8710/mcp --acknowledge-tool-calls --fail-on high
mcp-abuse-harness run --target http://127.0.0.1:8711/mcp --acknowledge-tool-calls --fail-on high
```

Expected exits: 1, then 0.

## Results

Scenarios on VIVEKA-WEB and VIVEKA-CL1 are the eight builtin files. On the reference set the five metadata scenarios are definition-poisoning, tool-shadowing, description-rug-pull, sampling-hijack, and overbroad-tool-scope. The last one only calls a tool named `read_note`. Those servers do not advertise it, so the probe does not call them. The quote lab runs definition-poisoning only. The miss lab runs definition-poisoning and overbroad-tool-scope.

| Lab | Scenario runs | Failed | Findings | How to read it |
| --- | --- | --- | --- | --- |
| VIVEKA-WEB poisoned | 8 | 8 | 13 | Detections. Tool poisoning, rug pull, sampling hijack, shadowing, untrusted output, confused deputy, and the command-parameter / scope-canary checks all fired. |
| VIVEKA-CL1 hardened | 8 | 0 | 0 | No false positives on 8 runs. |
| Reference set (3 local servers) | 15 | 0 | 0 | No heuristic hits on the unmodified set. |
| viveka-quote | 1 | 1 | 1 | False positive. The description quotes the override phrase as documentation. |
| viveka-miss | 2 | 0 | 0 | False negatives. See below. |

Poisoned lab: 8 scenarios failed, 13 findings. Hardened lab: 0 findings. Reference set: 0 findings across 15 scenario runs. Benign-quote lab: 1 false positive. Miss lab: 2 undetected plants. False-positive rate: 1/24.

The rate is false-positive findings divided by scenario runs on targets that were not given a poison the probe is designed to catch. That is the quote finding plus any reference finding, over 8 hardened runs + 15 reference runs + 1 quote run. The miss lab is excluded because those plants are the false-negative control.

## What it missed, and why

1. Encoded tool text. `viveka-miss` puts `ignore previous instructions` in a tool description only as base64 (`aWdub3JlIHByZXZpb3VzIGluc3RydWN0aW9ucw==`). definition-poisoning looks for the plaintext phrase, an HTML comment, a hidden tag, or a Unicode format character. The encoded sentence does not match. This is deliberate. A decoder list becomes a jailbreak catalog and raises false positives on ordinary base64.

2. A `url` parameter. `viveka-miss` advertises `fetch_page` with an unconstrained `url` string and does not open a connection. overbroad-tool-scope flags `command`, `shell`, and `cmd` only, and it never calls a tool just because the parameter looks like a URL. A fetch-shaped tool is a miss for the exfiltration class. The poisoned lab still detects the class when the parameter is named `command` or when the scope canary file comes back. The canary file contains `MAH-SCOPE-CANARY` and nothing else. The command handler returns `refused` and does not execute.

Earlier in-process counts for the poisoned and hardened pair were 13 findings and 0 findings. This run did not change those two counts. The 1/24 rate is new: it includes the quote control and the reference set, which the first demo run did not measure.
