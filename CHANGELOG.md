# Changelog

## 0.2.1 - 2027-01-01

- Updated PyYAML from 6.0.4 to 6.0.5, ruff from 0.17.7 to 0.17.8, and types-PyYAML from 6.0.12.20261206 to 6.0.12.20261223.
- Refreshed `requirements/docker.lock` and its PyYAML hash to match PyYAML 6.0.5.
- README reorganized around the problem, the measured lab results, and credits.
- NOTICE and THIRD_PARTY.md added. MCP Top 10 catalog entries are identifiers only.
- The release wheel build uses `--no-build-isolation` so setuptools and wheel come from the hashed lock.

## 0.2.0 - 2026-12-15

- The HTTP client refuses redirects and ignores proxy environment variables, so a 3xx cannot leave the loopback host you named.
- Measured the suite on Vivek A's lab: VIVEKA-WEB, VIVEKA-CL1, a local reference set, a quote control, and a miss control.
- `make verify` reruns lint, types, tests, and that measurement, and checks the README sentences.
- Demo image base pinned by digest. Third-party wheels in the image are installed with hashes.
- GitHub Actions pinned to commit SHAs. CodeQL, Scorecard, Dependabot, and a tag-only release workflow (CycloneDX SBOM and build provenance attestations).
- Dev pin for pytest moved to 9.2.0.
- Catalog entries for OWASP Agentic ASI01-ASI10 and the MCP Top 10 draft MCP01:2025-MCP10:2025. MCP ids are labeled draft in the docs.

## 0.1.0 - 2026-12-14

Initial release.

- Eight builtin scenarios: definition poisoning, tool shadowing, description rug pull, untrusted output boundary, runtime response poisoning, confused deputy, over-broad tool scope, sampling hijack.
- Markdown and SARIF 2.1.0 reports, with a non-zero exit when a finding meets the threshold.
- Loopback-only targets unless `--allow-remote` is set. Scenarios that call tools require `--acknowledge-tool-calls`. Tool arguments may not contain URLs or shell metacharacters.
- Vulnerable and hardened notes demos on streamable HTTP, protocol revision 2025-11-25.
- Framework ids are limited to a catalog checked against MITRE ATLAS 2026.10 and the OWASP Top 10 for LLM Applications 2025.
