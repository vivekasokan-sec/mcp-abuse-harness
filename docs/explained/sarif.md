# What is a SARIF file?

SARIF means Static Analysis Results Interchange Format. Version 2.1.0 is a JSON shape that code-scanning tools already know how to ingest. This project writes `report.sarif` next to the Markdown report when you pass `--format md,sarif` and `--out`.

## A simple example

Each builtin scenario becomes a rule. Each finding becomes a result with a `ruleId`, a `level` (`error`, `warning`, or `note`), and a location that points at the scenario YAML file. The poisoned lab produces 13 results. The hardened lab produces an empty `results` array.

## Why it matters

A Markdown report is for a person. SARIF is for a pipeline that already displays security findings. The location is the scenario file because the check is dynamic: there is no source line inside the target server to cite.

Unicode format characters are written as `[U+XXXX]` so a zero-width character in a tool name cannot hide in the file.
