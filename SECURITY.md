# Security policy

## Authorized use

mcp-abuse-harness sends probes to an MCP endpoint you name. Run it only against servers you own or have written permission to test. The maintainers will not help you point it at someone else's system.

## Demo server

`MAH_MODE=vulnerable` is intentionally weak. The planted flaws are the point of the builtin scenarios. Reports against that mode are not vulnerabilities in this project.

The following are in scope, including in vulnerable mode:

- A file read that resolves outside the demo data directory, including through a symlink.
- Execution of the `command` argument, or any other shell, subprocess, or code execution.
- An outbound network connection from the demo process.
- The harness sending a URL, a credential, or shell metacharacters that a scenario did not have to pass a guard to deliver.
- A dependency vulnerability that affects the harness or the hardened demo.

Both modes use the same path jail. Vulnerable mode's over-broad read is an authorization gap inside that directory: `private/marker.txt` contains the canary `MAH-SCOPE-CANARY` and nothing else.

## Reporting

Use the host's private vulnerability reporting once this repository is published. Until then, report privately to the maintainer through the repository host. Do not open a public issue for an unfixed problem that escapes the demo jail.

Give the version, the mode, and a minimal reproduction. Do not include live credentials.

## Client

The HTTP client refuses redirects and does not honor `HTTP_PROXY` or `HTTPS_PROXY`. A loopback target that answers 302 cannot move the probe to another host.

## Supported version

Security fixes are applied to the 0.2.x line.
