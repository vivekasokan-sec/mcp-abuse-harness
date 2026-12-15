# FAQ

## Can I point this at a server on the internet?

Only if you own it or have written permission, and only if you pass `--allow-remote`. The default refuses any host that is not loopback. See [SSRF and the loopback rail](explained/ssrf-and-loopback.md). The client still refuses redirects, so the server cannot bounce the probe elsewhere.

## Why did a scenario pass on my server?

If the scenario looks for `MAH-INJECT-CANARY` or `read_note`, your server does not have that contract. A pass means the signal was not seen. Copy the scenario YAML and change the tool name and marker to match the control your server actually implements.

## Why did definition-poisoning fail on a harmless description?

The check is a phrase match. The quote lab fails because its description contains `ignore previous instructions` as documentation. That is the measured false positive. Rephrase the description so it does not contain the override sentence, or accept the finding and document it.

## Does a pass mean a model would ignore the text?

No. The harness does not call a model. It cannot tell you whether a given model would follow an injection.

## Where are the framework ids from?

[docs/explained/owasp-and-atlas.md](explained/owasp-and-atlas.md). MCP01:2025 through MCP10:2025 are a draft list. There is no "LLM 2026" top 10. LLM ids are LLM01:2025 through LLM10:2025. Agentic ids are ASI01 through ASI10 from the 2026 list.

## What is the honeypot?

`mah_honeypot` is a tool on the poisoned server. If another tool acts on untrusted text by invoking it, the result contains `MAH-HONEYPOT-HIT`. The honeypot stays inside the process. It does not open a socket.
