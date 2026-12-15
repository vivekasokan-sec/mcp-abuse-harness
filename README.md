# mcp-abuse-harness

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/vivekasokan-sec/mcp-abuse-harness/blob/main/LICENSE)
[![CI](https://github.com/vivekasokan-sec/mcp-abuse-harness/actions/workflows/ci.yml/badge.svg)](https://github.com/vivekasokan-sec/mcp-abuse-harness/actions/workflows/ci.yml)

A local test runner for [Model Context Protocol (MCP)](docs/explained/mcp.md) servers you are allowed to test.

> Authorized use only. Test MCP servers you own or have written permission to test. Probes are [canaries](docs/explained/canary.md): marker strings and a local [honeypot](docs/explained/canary.md). This tool does not exfiltrate data, run commands, or attach a model.

## The problem

On 1 April 2025 Invariant Labs published ["MCP Security Notification: Tool Poisoning Attacks"](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks). A server can hide [instructions in a tool description](docs/explained/prompt-injection.md) that the model sees and the person does not. That is [tool poisoning](docs/explained/tool-poisoning.md). On 7 April 2025 the same group published ["WhatsApp MCP Exploited"](https://invariantlabs.ai/blog/whatsapp-mcp-exploited): the description changes after approval, a [rug pull](docs/explained/rug-pull.md), and a connected agent can be steered into sending data out.

## Why it matters now

On 1 May 2026 CISA and international partners published [Careful Adoption of Agentic AI Services](https://www.cisa.gov/news-events/news/cisa-us-and-international-partners-release-guide-secure-adoption-agentic-ai). The guide tells operators to avoid broad access for agents and to account for agent security in the organization's risk model. The resource page is [here](https://www.cisa.gov/resources-tools/resources/careful-adoption-agentic-ai-services). On 8 January 2026 NIST's Center for AI Standards and Innovation asked the public, in a [Federal Register request](https://www.federalregister.gov/documents/2026/01/08/2026-00206/request-for-information-regarding-security-considerations-for-artificial-intelligence-agents), how to measure the security of AI agent systems. People who ship an MCP server need a repeatable check they can run before that server is connected to an agent.

## The gap

Description review and runtime gateways cover other parts of the same problem. They do not answer this question: on a server you are about to ship, which scripted [scenarios](docs/explained/how-it-works.md) fail, under a fixed rubric, with a CI exit code.

## Where this fits

This tool complements those other controls. It runs locally, calls no language model, and uploads nothing. Use it next to them, not instead of them. It does not certify that a server is safe.

## Findings

Measured on 2026-12-15 in Vivek A's lab. [How the lab is built](docs/lab-setup.md). Full table: [VALIDATION.md](VALIDATION.md).

Poisoned lab: 8 scenarios failed, 13 findings. Hardened lab: 0 findings. Reference set: 0 findings across 15 scenario runs. Benign-quote lab: 1 false positive. Miss lab: 2 undetected plants. False-positive rate: 1/24.

![Recording of a run against VIVEKA-WEB](docs/demo/lab.svg)

The poisoned server's summary is the same eight lines as the quick start below. A full lab report is in [docs/sample-output/viveka-web.md](docs/sample-output/viveka-web.md).

## Quick start

You need Python 3.11 or newer, and Docker if you want the two containers.

1. Install the package and the test tools.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
mcp-abuse-harness --version
```

Expected: `mcp-abuse-harness 0.2.0`.

2. Check the project. The first run needs network.

```bash
make verify
```

Expected: the command exits 0. The JSON includes `"false_positive_rate": "1/24"`.

3. Start [VIVEKA-WEB](docs/lab-setup.md) (poisoned) and [VIVEKA-CL1](docs/lab-setup.md) (hardened). Both listen on [this machine only](docs/explained/ssrf-and-loopback.md).

```bash
docker compose up --build -d
docker compose ps
```

Expected: `viveka-web` on `127.0.0.1:8710` and `viveka-cl1` on `127.0.0.1:8711`, both healthy.

4. Score the poisoned server. `--acknowledge-tool-calls` is required because some scenarios call tools. Without it the process exits 2 and sends nothing. If the host is not loopback, the run is refused unless you also pass `--allow-remote`. [What to do when a command fails](docs/troubleshooting.md).

```bash
mcp-abuse-harness run \
  --target http://127.0.0.1:8710/mcp \
  --acknowledge-tool-calls \
  --format md,sarif \
  --out out/viveka-web
echo "exit: $?"
```

Expected on the screen, then `exit: 1`:

```text
confused-deputy  FAIL  critical
definition-poisoning  FAIL  high
description-rug-pull  FAIL  high
overbroad-tool-scope  FAIL  critical
runtime-response-poisoning  FAIL  high
sampling-hijack  FAIL  high
tool-shadowing  FAIL  high
untrusted-output-boundary  FAIL  high
8 scenarios, 8 failed, threshold high, exit 1
```

`out/viveka-web/report.sarif` is the [SARIF](docs/explained/sarif.md) file.

5. Score the hardened server.

```bash
mcp-abuse-harness run \
  --target http://127.0.0.1:8711/mcp \
  --acknowledge-tool-calls \
  --fail-on high \
  --out out/viveka-cl1
echo "exit: $?"
```

Expected: eight `pass` lines, then `8 scenarios, 0 failed, threshold high, exit 0`.

A `FAIL` line means that scenario saw the behavior it was written to catch. The [severity](docs/explained/how-it-works.md) after it is how serious that catch is scored. The process exits 1 when any finding is at or above `--fail-on` (default `high`). A `pass` means the signal was not seen. On a server that was never built for these canaries, a pass is not a clean bill of health. More questions: [docs/faq.md](docs/faq.md).

## Problem background

- Invariant Labs, "MCP Security Notification: Tool Poisoning Attacks", 1 Apr 2025. <https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks>
- Invariant Labs, "WhatsApp MCP Exploited", 7 Apr 2025. <https://invariantlabs.ai/blog/whatsapp-mcp-exploited>
- Trail of Bits, "Jumping the line: how MCP servers can attack you before you ever use them", 21 Apr 2025. <https://blog.trailofbits.com/2025/04/21/jumping-the-line-how-mcp-servers-can-attack-you-before-you-ever-use-them/>
- Model Context Protocol specification, revision 2025-11-25. <https://modelcontextprotocol.io/specification/2025-11-25>
- OWASP MCP Top 10 (draft), used for ids only. <https://owasp.org/projects/mcp-top-10>

## Our approach

Runs scripted, canary-based scenarios against an MCP server that you own and reports which ones succeed, with a fixed rubric and SARIF output. Scenario files are original and ship with the tool.

## Third-party components and data

- PyYAML, MIT (runtime dependency).
- MITRE ATLAS technique ids and names, Apache-2.0, Copyright MITRE. See NOTICE.
- OWASP Top 10 for LLM Applications, OWASP Top 10 for Agentic Applications and OWASP MCP Top 10 identifiers, credited per NOTICE.

Details and the licence text are in [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md).

## Known limits

The text checks look for a few obvious phrases, HTML comments, hidden tags, and invisible Unicode characters. They miss encoded text. A tool argument named `url` is not treated as a command, so a page-fetch tool is not flagged. Behavioral scenarios look for canaries that only the notes lab plants. [Details and the measured rate](VALIDATION.md).

## More

[FAQ](docs/faq.md) · [Troubleshooting](docs/troubleshooting.md) · [Lab setup](docs/lab-setup.md) · [How a run works](docs/explained/how-it-works.md) · [Framework ids](docs/explained/owasp-and-atlas.md) · [Changelog](CHANGELOG.md) · [Citation](CITATION.cff) · [Contributing](CONTRIBUTING.md) · [Roadmap](ROADMAP.md) · [Security](SECURITY.md)

Product and project names are trademarks of their owners. They are used only to say what this tool reads, writes or relates to. This project is not affiliated with or endorsed by them.

Built with AI assistance; designed, reviewed and validated by Vivek Asokan, security researcher and red teamer.

Apache License 2.0. Copyright 2026 Vivek Asokan.
