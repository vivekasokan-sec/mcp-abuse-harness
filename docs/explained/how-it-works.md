# How a run works

A scenario is one YAML file that names a check, how serious a hit is, and what the probe is allowed to do. Severity is that seriousness label: `critical`, `high`, `medium`, or `low`. The command `mcp-abuse-harness run` connects to one MCP server and runs each scenario in its own session. A session is one initialize handshake plus the calls that scenario needs. One scenario cannot change what the next one sees.

## A simple example

1. The client sends `initialize` and then `notifications/initialized`.
2. A metadata scenario calls `tools/list` and reads descriptions. It does not call a tool.
3. A behavioral scenario calls one named tool with a canary argument. A canary is a marker string, such as `MAH-HONEYPOT-HIT`, that only the planted behavior should produce.
4. Failed checks become findings. The exit code is 1 if any finding is at least as serious as `--fail-on`.

The HTTP client refuses redirects and ignores proxy environment variables, so a 302 cannot move the connection off the host you named.

## Why it matters

The score is the server's behavior, not a model's opinion. A pass on a server that does not implement the notes tools means the canary was absent. Read [the validation notes](../../VALIDATION.md) before treating a pass as a clean bill of health.
