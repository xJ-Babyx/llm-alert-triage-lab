.PHONY: up down setup pipeline test lint showcase

up:        ## start Elasticsearch and Kibana
	docker compose up -d

down:
	docker compose down

setup:     ## install the Python package in a virtualenv
	python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'

pipeline:  ## replay datasets, build rules, detect, apply suggested labels
	.venv/bin/triage-lab ingest --recreate
	.venv/bin/triage-lab build-rules
	.venv/bin/triage-lab detect
	.venv/bin/triage-lab prelabel

test:
	.venv/bin/pytest -q

lint:
	.venv/bin/ruff check .

showcase:  ## rebuild site/index.html and docs/img/results.svg from the latest results
	.venv/bin/triage-lab showcase results/2026-12-20-claude-opus-5-5
