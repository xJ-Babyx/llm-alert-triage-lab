# LLM Alert Triage Lab

[![CI](https://github.com/xJ-Babyx/llm-alert-triage-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/xJ-Babyx/llm-alert-triage-lab/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![Sigma](https://img.shields.io/badge/detections-SigmaHQ-5a2d82)
![Elastic](https://img.shields.io/badge/SIEM-Elasticsearch%209-005571)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Can a large language model cut the false positives from noisy Sigma detections
without hiding real attacks?** I built this lab to measure that properly rather
than take it on faith.

> **76.5 per cent fewer false positives, with every attack kept.** On 268 alerts
> from 10 public attack recordings, LLM triage (Claude Opus 5.5) closed 62 of the
> 81 false positives and suppressed none of the 187 real attacks. Every label has
> been reviewed against the raw evidence and the datasets' own documentation
> ([how](docs/label-review.md)), and the review changed none of them.

**[Explore every alert and verdict](https://xj-babyx.github.io/llm-alert-triage-lab/)** ·
[Findings](docs/findings.md) ·
[Full report](results/2026-12-20-claude-opus-5-5/report-anthropic.md) ·
[Labelling method](docs/labelling.md)

![Before and after triage](docs/img/results.svg)

The lab replays public attack recordings into Elasticsearch and runs more than
2,000 community Sigma rules over them. Each alert then goes to a model along with
the context an analyst would pull first, which is the triggering event, its
process ancestry and what the same process did next. The model returns a
structured verdict, and I score those verdicts against labelled ground truth.

Recall has to stay at 100 per cent, so an alert is only closed when the model
says `benign` with `high` confidence and anything else, including errors and
refusals, stays in the analyst queue. That rule earned its place in the first
run, when the model called six lateral-movement logons benign but only with
medium confidence, so all six were kept
([details](docs/findings.md#1-the-confidence-gate-is-what-kept-recall-at-100-per-cent)).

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
  covering credential dumping, UAC bypass, PsExec, WMI execution and
  persistence. Each recording also contains the hosts' normal background
  activity, which is where most of the noise comes from.
* **Detections:** [SigmaHQ](https://github.com/SigmaHQ/sigma) rules pinned to a
  single commit and converted with [pySigma](https://github.com/SigmaHQ/pySigma).
  I kept the low and medium rules on purpose, because that is where the false
  positives live.
* **Triage:** Claude through the Anthropic API with JSON-schema output, and a
  fallback if the model declines to answer. A local Ollama model can run the
  same alerts for comparison.
* **Ground truth:** `datasets/labels.csv` holds one label per alert with the
  reason behind it, built from each recording's documented attack and never
  from a model ([method](docs/labelling.md)).

## Quick start

You will need Docker, Python 3.11 or later and an Anthropic API account.

```bash
cp .env.example .env
make up          # Elasticsearch on localhost:9200, Kibana on localhost:5601
make setup       # Python virtualenv
make pipeline    # replay datasets, build rules, detect, apply labels

ant auth login   # or set ANTHROPIC_API_KEY in .env
.venv/bin/triage-lab triage --limit 25   # small, cheap first run
.venv/bin/triage-lab score
```

If you don't have Docker, `triage-lab export-contexts` saves every alert's
evidence to `data/contexts.jsonl`, and `triage-lab triage --offline` then runs
from that file with nothing more than Python and an API key.

Each stage is also available as its own command: `triage-lab ingest`,
`build-rules`, `detect`, `prelabel`, `export-contexts`, `triage` and `score`.
`triage-lab showcase <results folder>` builds the results explorer in `site/`
along with the chart in `docs/img/`. `triage-lab review-sheet` and
`apply-review` handle the hand review of the labels ([how](docs/label-review.md)).

## Verdict format (illustrative example)

```json
{
  "verdict": "benign",
  "confidence": "high",
  "reasoning": "The 'public IP' is 172.18.38.6, inside 172.16.0.0/12 ...",
  "key_evidence": ["IpAddress=172.18.38.6", "TargetUserName=WEC$"],
  "attack_technique": "none",
  "recommended_action": "Close, and tune the rule to exclude 172.16.0.0/12"
}
```

## Design choices

* **Fail open.** Errors, refusals and schema failures become `needs_review`
  and are never treated as `benign`.
* **Log data is untrusted.** Attackers control part of what ends up in logs, so
  alert content is wrapped in tags and the prompt tells the model never to
  follow instructions it finds there. The results page treats it the same way
  and never renders it as HTML.
* **Reproducible.** Datasets and rules come from pinned public sources, so
  anyone can rerun the pipeline and get the same alerts.
* **Measured, not claimed.** Every figure comes from `triage-lab score`, which
  also records token usage and the time taken per alert.

## Roadmap

- [x] Phase 0: Elastic stack in Docker, project layout
- [x] Phase 1: dataset replay, Sigma compilation and detection, plus the context builder and triage service
- [x] Phase 2: ground-truth labels from the datasets' own documentation ([method](docs/labelling.md)), reviewed group by group
- [x] Phase 3a: first results, 76.5% fewer false positives at 100% recall ([report](results/2026-12-20-claude-opus-5-5/report-anthropic.md), [findings](docs/findings.md))
- [ ] Phase 3b: prompt iteration with host and user context, then a comparison against a local model
- [ ] Phase 4: a live lab with a domain controller and a workstation running Sysmon and Atomic Red Team ([plan](lab/README.md))
- [x] Phase 5a: results chart and explorer, plus the first write-up
- [x] Phase 5b: label review of all 268 alerts and a re-score (no labels changed, [findings](docs/findings.md#how-the-labels-were-reviewed))

## Repository layout

```
triage/            Python package: ingest, rules, detect, context, providers, run, evaluate, showcase
prompts/           system prompt for the triage model
detections/        Sigma sources (pinned) and custom rules
datasets/          dataset catalogue and labels (no raw logs)
lab/               Phase 4 live lab plan
docs/              findings, labelling method, clean-room statement, images
results/           saved verdicts and reports, one folder per run
.github/workflows/ CI (lint, tests) and the GitHub Pages results page
tests/
```

## Licence and attribution

The code is under the MIT licence. SigmaHQ rules are downloaded at build time
and stay under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License),
and the OTRF Security Datasets are MIT. This is an independent personal project,
as set out in [docs/clean-room.md](docs/clean-room.md).
