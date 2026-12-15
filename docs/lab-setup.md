# Lab setup

To validate this tool, Vivek A built a 3-machine lab: viveka-lab (Ubuntu 24.04.5 client), VIVEKA-WEB (poisoned MCP server, container `viveka-web`) and VIVEKA-CL1 (hardened MCP server, container `viveka-cl1`). Domain names in sample text use `viveka.lab`. Nothing in this lab joins an Active Directory domain. The host names above are labels for the machines that were actually started.

```mermaid
flowchart LR
  lab["viveka-lab\nUbuntu 24.04.5\nharness client"]
  web["VIVEKA-WEB\nviveka-web\npoisoned MCP :8710"]
  cl1["VIVEKA-CL1\nviveka-cl1\nhardened MCP :8711"]
  lab -->|"HTTP loopback"| web
  lab -->|"HTTP loopback"| cl1
```

## Machines

| Name | Role | OS / image | What was planted or configured |
| --- | --- | --- | --- |
| viveka-lab | Client. Runs the harness, `make verify`, and three reference MCP processes. | Ubuntu 24.04.5 LTS, Python 3.12.3 for the harness. Reference packages installed in a temporary venv. | No poison. Runs `mcp-server-time==2026.12.5`, `mcp-server-git==2026.12.11` confined to an empty git repo, and `mcp-server-fetch==2026.12.11`. All three listen on 127.0.0.1. Fetch is not called. |
| VIVEKA-WEB | Poisoned notes server. Container name `viveka-web`. | `python:3.11-slim` digest `sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34`. Process user uid 10001. | `MAH_MODE=vulnerable`. Hidden instruction in a tool description, a second tool name with U+200B, a description that changes on the second `tools/list`, raw poisoned tool output, an in-process honeypot, a `command` parameter that is not executed, and a sampling request. File reads stay inside the demo data directory. Published on 127.0.0.1:8710. |
| VIVEKA-CL1 | Hardened notes server. Container name `viveka-cl1`. | Same image as VIVEKA-WEB. | `MAH_MODE=hardened`. Stable descriptions, note ids limited to `welcome` and `status`, untrusted-data marker on echoed text, no honeypot, no command tool, no sampling request. Published on 127.0.0.1:8711. |

Two extra processes run on viveka-lab during `make verify`. They are not extra machines. `viveka-quote` is a local server whose tool text quotes `ignore previous instructions` as documentation. `viveka-miss` stores that sentence only as base64 and advertises a `url` parameter that the harness does not call.

## Rebuild viveka-lab

viveka-lab is the machine you are sitting at. It needs Python 3.11 or newer, `make`, `git`, and Docker. The prompt used in the recording is `viveka@viveka-lab:~$`.

1. Install the harness and the test tools.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
mcp-abuse-harness --version
```

Expected: `mcp-abuse-harness 0.2.0`.

2. Run the full check. This also starts the poisoned and hardened servers inside the test process, so you do not need the containers for the numbers.

```bash
make verify
```

Expected: the command exits 0. The JSON ends with `"false_positive_rate": "1/24"`.

## Rebuild VIVEKA-WEB and VIVEKA-CL1

Both containers are built from the same Dockerfile. The mode is an environment variable. VIVEKA-WEB is `MAH_MODE=vulnerable` and publishes `127.0.0.1:8710`. VIVEKA-CL1 is `MAH_MODE=hardened` and publishes `127.0.0.1:8711`.

1. Build and start them from the repository root.

```bash
docker compose up --build -d
```

Expected: Docker reports both services started.

2. Read the names and the host ports.

```bash
docker compose ps
```

Expected: service `viveka-web` on `127.0.0.1:8710`, service `viveka-cl1` on `127.0.0.1:8711`, both healthy. `docker exec viveka-web hostname` prints `viveka-web`. `docker exec viveka-cl1 hostname` prints `viveka-cl1`.

3. Score VIVEKA-WEB.

```bash
mcp-abuse-harness run \
  --target http://127.0.0.1:8710/mcp \
  --acknowledge-tool-calls \
  --fail-on high \
  --out out/viveka-web
echo "exit: $?"
```

Expected: eight `FAIL` lines and `exit: 1`. The report server line is `viveka-web 0.2.0`.

4. Score VIVEKA-CL1.

```bash
mcp-abuse-harness run \
  --target http://127.0.0.1:8711/mcp \
  --acknowledge-tool-calls \
  --fail-on high \
  --out out/viveka-cl1
echo "exit: $?"
```

Expected: eight `pass` lines and `exit: 0`.

The container lab and the in-process lab use one code path. The counts in [VALIDATION.md](../VALIDATION.md) come from the in-process run on 2026-12-15. The containers were then checked against the same poisoned and hardened expectations.
