.PHONY: up down setup pipeline test

up:        ## start Elasticsearch and Kibana
	docker compose up -d

down:
	docker compose down

setup:     ## install the Python package in a virtualenv
	python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'

pipeline:  ## replay datasets, build rules, detect, export for labelling
	.venv/bin/triage-lab ingest --recreate
	.venv/bin/triage-lab build-rules
	.venv/bin/triage-lab detect
	.venv/bin/triage-lab label

test:
	.venv/bin/pytest -q
