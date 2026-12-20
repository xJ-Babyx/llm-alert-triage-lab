# LLM Alert Triage Lab

[![CI](https://github.com/xJ-Babyx/llm-alert-triage-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/xJ-Babyx/llm-alert-triage-lab/actions/workflows/ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776ab)
![Sigma](https://img.shields.io/badge/detections-SigmaHQ-5a2d82)
![Elastic](https://img.shields.io/badge/SIEM-Elasticsearch%209-005571)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

I built this lab to find out how many noisy Sigma alerts an LLM could close without taking anything malicious out of the analyst queue.

In the first run, Claude Opus 5.5 helped cut the queue from 268 alerts to 206. False positives dropped from 81 to 19, a reduction of 76.5%. All 187 malicious alerts stayed in the queue. I checked every label against the raw events and the recordings’ documentation. None changed. [Here’s how I reviewed them](docs/label-review.md).

[Explore the alerts and verdicts](https://xj-babyx.github.io/llm-alert-triage-lab/) · [Findings](docs/findings.md) · [Full report](results/2026-12-20-claude-opus-5-5/report-anthropic.md) · [Labelling method](docs/labelling.md)

![Before and after triage](docs/img/results.svg)

The lab replays 10 public attack recordings into Elasticsearch and runs more than 2,000 SigmaHQ rules against them. The model gets one alert at a time: the event that fired the rule, its process ancestry and any other activity from the same process. I score its verdict against the reviewed label.

The model doesn’t get the final say on what closes. Only a `benign` verdict with `high` confidence takes an alert out of the queue. That mattered on the first run: the model called six lateral-movement logons benign, but only with medium confidence, so an analyst would still see all six. [What the model missed](docs/findings.md#1-the-confidence-gate-is-what-kept-recall-at-100-per-cent).

<p align="center"><img src="docs/img/demo.gif" alt="Results explorer filtered to alerts where the model and the reviewed label disagree" width="860"></p>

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
    J --> K[Scoring vs reviewed labels]
```

1. Replay [OTRF Security Datasets](https://github.com/OTRF/Security-Datasets) into Elasticsearch. The recordings include Windows Security and Sysmon events, with normal background activity alongside the simulated attacks.
2. Convert the pinned [SigmaHQ rules](https://github.com/SigmaHQ/sigma) to Lucene using [pySigma](https://github.com/SigmaHQ/pySigma). I kept low- and medium-severity rules because I wanted to see how triage handled noisy detections.
3. Build an evidence bundle for each alert and send it to Claude through the Anthropic API. The API returns a structured verdict. Ollama can run the same alerts locally for comparison.
4. Score the verdicts against `datasets/labels.csv`. Those labels come from the recordings and their documentation, not the triage model’s answers. Each label has a reason.

## Quick start

You’ll need Docker, Python 3.11 or later and an Anthropic API account.

```bash
cp .env.example .env
make up
make setup
make pipeline

ant auth login
.venv/bin/triage-lab triage --limit 25
.venv/bin/triage-lab score
```

`make up` starts Elasticsearch on `localhost:9200` and Kibana on `localhost:5601`. `make pipeline` replays the datasets, builds and runs the rules, and applies the labels. If you don’t use `ant auth login`, set `ANTHROPIC_API_KEY` in `.env`.

If you already have exported evidence, you can rerun triage without Docker. `triage-lab export-contexts` writes the bundles to `data/contexts.jsonl`; `triage-lab triage --offline` reads that file using Python and an API key.

The pipeline commands are `ingest`, `build-rules`, `detect`, `prelabel`, `export-contexts`, `triage` and `score`. Run `triage-lab showcase <results folder>` to rebuild the explorer in `site/` and the chart in `docs/img/`. See [Label review](docs/label-review.md) for `review-sheet` and `apply-review`.

## Example verdict

```json
{
  "verdict": "benign",
  "confidence": "high",
  "reasoning": "The source address, 172.18.38.6, is private, and the logon came from the WEC$ computer account.",
  "key_evidence": ["IpAddress=172.18.38.6", "TargetUserName=WEC$"],
  "attack_technique": "none",
  "recommended_action": "Close this alert and review the rule's private-address exclusions."
}
```

## Design choices

- Keep alerts visible when something goes wrong. Errors, refusals and invalid output become `needs_review`, not `benign`.
- Treat log text as evidence, not instructions. An attacker can control some of what ends up in a log. The prompt makes that distinction, and the results page displays log data as text.
- Pin the public datasets and rules so someone else can rerun the pipeline against the same inputs.
- Record token usage and time per alert alongside the scores.

## Roadmap

- [x] Phases 0–1: Run Elasticsearch in Docker, replay the datasets, compile Sigma rules and build the triage pipeline.
- [x] Phase 2: Label the alerts from the recordings and their documentation.
- [x] Phase 3a: Publish the [first run](results/2026-12-20-claude-opus-5-5/report-anthropic.md): 76.5% fewer false positives at 100% queue recall.
- [ ] Phase 3b: Add host and user context, then compare with a local model.
- [ ] Phase 4: Collect fresh telemetry in a [Windows lab](lab/README.md).
- [x] Phase 5a: Publish the chart, results explorer and findings.
- [x] Phase 5b: Review all 268 labels and re-score the run. No labels changed.

## Repository layout

```
triage/             Python pipeline: replay, detection, context, triage, scoring and explorer
prompts/            Triage prompt
detections/         Pinned Sigma sources and custom rules
datasets/           Dataset catalogue and labels; no raw logs
lab/                Live lab plan
docs/               Findings, labelling notes, clean-room statement and images
results/            Saved verdicts and reports, one folder per run
.github/workflows/  CI and GitHub Pages publishing
tests/              Tests
```

## Licence and attribution

The code is MIT-licensed. SigmaHQ rules are downloaded at build time and remain under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). OTRF Security Datasets are MIT-licensed. I built this as an independent personal project; see the [clean-room statement](docs/clean-room.md).
