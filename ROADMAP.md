# Roadmap

The next three versions after 0.2.0. Each one is a gap measured in VALIDATION.md or a missing operator control. None of them add a model, a cloud upload, or a real exfiltration payload.

## 0.3.0

- A scenario type for unconstrained `url` parameters, off unless the scenario opts in, so a fetch-shaped tool can be scored without calling it.
- Keep the current `command` / `shell` / `cmd` check as it is. Do not start calling URL tools.

## 0.4.0

- Optional resource and prompt listing, with the same definition and rug-pull comparisons already used for tools.
- Still no decoder corpus. Encoded plants stay a documented miss unless a scenario author supplies the exact marker.

## 0.5.0

- A way to pass a single header file for a server that requires a bearer token, read by the process and never printed in the report or the command line.
- A checked-in corpus of benign tool descriptions, so the 1/24 false-positive rate can be remeasured when the phrase list changes.
