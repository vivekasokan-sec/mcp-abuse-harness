#!/bin/bash
export PATH="$(cd "$(dirname "$0")/../.." && pwd)/.venv/bin:${PATH}"
printf 'viveka@viveka-lab:~$ mcp-abuse-harness --version\n'
mcp-abuse-harness --version
printf 'viveka@viveka-lab:~$ mcp-abuse-harness run --target http://127.0.0.1:8710/mcp --acknowledge-tool-calls --fail-on high --out /tmp/viveka-demo\n'
set +e
mcp-abuse-harness run --target http://127.0.0.1:8710/mcp --acknowledge-tool-calls --fail-on high --out /tmp/viveka-demo
code=$?
set -e
printf 'viveka@viveka-lab:~$ echo exit: %s\n' "$code"
printf 'exit: %s\n' "$code"
