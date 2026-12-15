# SSRF and the loopback rail

SSRF means server-side request forgery: a program that is allowed to call one address is tricked into calling a different one. Loopback means "this machine only." The addresses are `127.0.0.1`, `localhost`, and `::1`.

## A simple example

You set `--target http://127.0.0.1:8710/mcp`. That host is loopback, so the run is allowed. If that server answered HTTP 302 with a `Location` pointing at some other host, a client that follows redirects would open the other host even though you never named it. The harness refuses every redirect and ignores `HTTP_PROXY` and `HTTPS_PROXY`, so the connection stays on the host you wrote down.

A target that is not loopback is refused unless you also pass `--allow-remote`. Use that flag only for a server you are allowed to test.

## Why it matters

The safety check is useless if the first response can move the probe. The redirect refusal is the control. It is tested in `tests/test_redirect.py`.
