# LLM Alert Triage Lab

[![CI](https://github.com/xJ-Babyx/llm-alert-triage-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/xJ-Babyx/llm-alert-triage-lab/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![Sigma](https://img.shields.io/badge/detections-SigmaHQ-5a2d82)
![Elastic](https://img.shields.io/badge/SIEM-Elasticsearch%209-005571)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Can a large language model cut false positives from noisy Sigma detections
without hiding real attacks?** This lab measures it.

> **76.5% fewer false positives, 100% of attacks kept.** On 268 alerts from 10
> public attack recordings, LLM triage (Claude Opus 5.5) closed 62 of 81 false
> positives and suppressed none of the 187 real attacks.
> Scored against suggested labels from the datasets' documentation; human
> review is in progress.

**[Explore every alert and verdict](https://xj-babyx.github.io/llm-alert-triage-lab/)** ·
[Findings](docs/findings.md) ·
[Full report](results/2026-12-20-claude-opus-5-5/report-anthropic.md) ·
[Labelling method](docs/labelling.md)

![Before and after triage](docs/img/results.svg)

Public attack recordings are replayed into Elasticsearch, more than 2,000
community Sigma rules raise alerts, and each alert goes to a model with the
context an analyst would pull first: the triggering event, the process
ancestry, and what the same process did next. The model returns a structured
verdict, and the verdicts are scored against labelled ground truth.

Recall has to stay at 100%: an alert is only closed when the model says
`benign` with `high` confidence, and every error, refusal or uncertain answer
stays in the analyst queue. That gate mattered: the model called six
lateral-movement logons benign, but with medium confidence, so they were kept
([why](docs/findings.md#1-the-confidence-gate-is-what-kept-recall-at-100)).

<p align="center"><img src="docs/img/demo.gif" alt="Results explorer: filtering to the alerts where the model and the label disagree, then reading the model's reasoning" width="860"></p>

## How it works

```mermaid
flowchart LR
    A[OTRF Security Datasets<br/>Sysmon + Security logs] -->|replay| B[(Elasticsearch)]
    C[SigmaHQ rules<br/>pinned commit] -->|pySigma to Lucene| D[Detection runner]
    B --> D
    D --> E[Alerts]
    E --> F[Context builder<br/>ancestry, same-process events]
    B --> F
    F --> G{Model}
    G -->|default| H[Claude Opus 5.5<br/>Anthropic API]
    G -->|optional| I[Local model<br/>Ollama]
    H --> J[Structured verdict]
    I --> J
    J --> K[Scoring vs hand labels]
```

* **Telemetry:** recordings from [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets)
  (credential dumping, UAC bypass, PsExec, WMI, persistence and more). Each
  recording includes the hosts' normal background noise.
* **Detections:** [SigmaHQ](https://github.com/SigmaHQ/sigma) rules, pinned to
  one commit and converted with [pySigma](https://github.com/SigmaHQ/pySigma).
  Low and medium rules are kept on purpose, because that is where the noise is.
* **Triage:** Claude through the Anthropic API with JSON-schema output and a
  server-side fallback if the model declines. A local Ollama model can run the
  same alerts for comparison.
* **Ground truth:** `datasets/labels.csv`, one label per alert with its reason,
  built from each recording's documented attack, never from a model
  ([method](docs/labelling.md)).

## Quick start

Needs Docker, Python 3.11+, and an Anthropic API account.

```bash
cp .env.example .env
make up          # Elasticsearch on localhost:9200, Kibana on localhost:5601
make setup       # Python virtualenv
make pipeline    # replay datasets, build rules, detect, apply labels

ant auth login   # or set ANTHROPIC_API_KEY in .env
.venv/bin/triage-lab triage --limit 25   # small, cheap first run
.venv/bin/triage-lab score
```

No Docker? `triage-lab export-contexts` saves every alert's evidence to
`data/contexts.jsonl`, and `triage-lab triage --offline` runs from that file
with only Python and an API key.

Each command is also available on its own: `triage-lab ingest`,
`build-rules`, `detect`, `prelabel`, `export-contexts`, `triage`, `score`.
`triage-lab showcase <results folder>` builds the results explorer in `site/`
and the chart in `docs/img/`.

## Verdict format (illustrative example)

```json
{
  "verdict": "benign",
  "confidence": "high",
  "reasoning": "The 'public IP' is 172.18.38.6, inside 172.16.0.0/12 ...",
  "key_evidence": ["IpAddress=172.18.38.6", "TargetUserName=WEC$"],
  "attack_technique": "none",
  "recommended_action": "Close; tune the rule to exclude 172.16.0.0/12"
}
```

## Design choices

* **Fail open.** Errors, refusals and schema failures become `needs_review`, never `benign`.
* **Log data is untrusted.** Alert content is wrapped in tags and the prompt
  tells the model never to follow instructions found in it, because attackers
  control parts of what ends up in logs.
* **Reproducible.** Datasets and rules are fetched from pinned public sources,
  so anyone can rerun the pipeline and get the same alerts.
* **Measured, not claimed.** Results come from `triage-lab score` and include
  token usage and time per alert.

## Roadmap

- [x] Phase 0: Elastic stack in Docker, project layout
- [x] Phase 1: dataset replay, Sigma compilation, detection runner, context builder, triage service
- [x] Phase 2: ground-truth labels from the datasets' own documentation ([method](docs/labelling.md)); human review in progress
- [ ] Phase 3: first results ([done](results/2026-12-20-claude-opus-5-5/report-anthropic.md)), prompt iteration, Claude vs local model comparison
- [ ] Phase 4: live lab with a domain controller, a workstation, Sysmon and Atomic Red Team ([plan](lab/README.md))
- [ ] Phase 5: write-up ([first findings](docs/findings.md)), results chart and explorer (done), re-score after label review

## Repository layout

```
triage/            Python package: ingest, rules, detect, context, providers, run, evaluate, showcase
prompts/           system prompt for the triage model
detections/        Sigma sources (pinned) and custom rules
datasets/          dataset catalog and hand labels (no raw logs)
lab/               Phase 4 live lab plan
docs/              findings, labelling method, clean-room statement, images
results/           saved verdicts and reports, one folder per run
.github/workflows/ CI (lint, tests) and the GitHub Pages results page
tests/
```

## Licence and attribution

Code is MIT. SigmaHQ rules are downloaded at build time and stay under the
[Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License).
OTRF Security Datasets are MIT. This is an independent personal project, see
[docs/clean-room.md](docs/clean-room.md).
