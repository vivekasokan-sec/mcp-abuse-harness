# Troubleshooting

## `error: refusing to call tools without --acknowledge-tool-calls`

You asked to run a scenario that calls a tool, and you did not pass the flag. Add `--acknowledge-tool-calls` if you mean to call the tools named in those scenarios. The process exits 2. No request has been sent yet.

## `error: target is not loopback`

The host is not `localhost`, `127.0.0.1`, or `::1`. Add `--allow-remote` only for a server you are allowed to test. A redirect from a loopback server is still refused.

## `error: could not connect to target`

Nothing is listening. For the lab, run `docker compose ps` and wait until `viveka-web` and `viveka-cl1` are healthy. The URLs are `http://127.0.0.1:8710/mcp` and `http://127.0.0.1:8711/mcp`. The path `/mcp` is required.

## `make verify` fails while installing reference servers

The validation step installs three pinned packages from PyPI into a temporary virtualenv. You need network, `python3`, and `git`. Re-run `make verify`. The venv is `$TMPDIR/viveka-validation-venv`.

## `make verify` says README.md is missing a sentence

The measured sentences in the README and in VALIDATION.md must match `docs/validation/expected.json`. Do not edit one file without the others. Re-run `python -m mcp_abuse_harness.validation` and update the three files from that JSON.

## Docker build fails on a hash mismatch

`requirements/docker.lock` pins wheels by sha256. Do not change a version in the Dockerfile without regenerating the hash. The base image is pinned by digest as well.

## The hardened server exits 1

A finding on VIVEKA-CL1 means the hardened mode regressed. Read `report.md` for the scenario id. Compare it with the table in [docs/lab-setup.md](lab-setup.md).
