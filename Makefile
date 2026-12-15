ifeq ($(wildcard .venv/bin/python),)
PY := python
else
PY := .venv/bin/python
endif

.PHONY: verify lint types test validation

verify: lint types test validation

lint:
	$(PY) -m ruff check src tests
	$(PY) -m ruff format --check src tests

types:
	$(PY) -m mypy

test:
	$(PY) -m pytest

validation:
	$(PY) -m mcp_abuse_harness.validation --check
