"""Triage every alert and write one verdict per line to data/verdicts-<provider>.jsonl."""
from __future__ import annotations

import json
import time
from concurrent.futures import ThreadPoolExecutor

from .config import DATA_DIR
from .context import build_context
from .detect import load_alerts
from .es import client
from .providers import get_provider


CONTEXTS_FILE = DATA_DIR / "contexts.jsonl"


def verdicts_file(provider: str):
    return DATA_DIR / f"verdicts-{provider}.jsonl"


def export_contexts() -> None:
    """Save every alert's evidence bundle, so triage can run without Elasticsearch."""
    es = client()
    with CONTEXTS_FILE.open("w") as fh:
        alerts = load_alerts()
        for alert in alerts:
            fh.write(json.dumps({"alert_id": alert["alert_id"], "rule": alert["rule"]["title"],
                                 "dataset": alert["dataset"], "context": build_context(alert, es)}) + "\n")
    print(f"  wrote {len(alerts)} evidence bundles to {CONTEXTS_FILE}")


def _offline_items() -> list[dict]:
    if not CONTEXTS_FILE.exists():
        raise SystemExit(f"No {CONTEXTS_FILE}. Run: triage-lab export-contexts")
    return [json.loads(line) for line in CONTEXTS_FILE.open()]


def _spread(alerts: list[dict]) -> list[dict]:
    """Interleave alerts rule by rule, so a --limit sample covers many rules."""
    by_rule: dict[str, list[dict]] = {}
    for a in alerts:
        by_rule.setdefault(a["rule"], []).append(a)
    queues = list(by_rule.values())
    ordered = []
    while queues:
        ordered += [q.pop(0) for q in queues]
        queues = [q for q in queues if q]
    return ordered


def run(provider_name: str | None = None, limit: int | None = None, workers: int = 4,
        resume: bool = True, offline: bool = False) -> None:
    provider = get_provider(provider_name)
    out = verdicts_file(provider.name)
    done: set[str] = set()
    if resume and out.exists():
        done = {json.loads(line)["alert_id"] for line in out.open()}
    if offline:
        items = _offline_items()
        es = None
    else:
        es = client()
        items = [{"alert_id": a["alert_id"], "rule": a["rule"]["title"], "dataset": a["dataset"],
                  "alert": a} for a in load_alerts()]
    alerts = _spread([a for a in items if a["alert_id"] not in done])
    if limit:
        alerts = alerts[:limit]
    print(f"  triaging {len(alerts)} alerts with {provider.name} ({len(done)} already done)")

    def work(item: dict) -> dict:
        start = time.monotonic()
        bundle = item["context"] if offline else build_context(item["alert"], es)
        verdict, meta = provider.triage(bundle)
        return {"alert_id": item["alert_id"], "rule": item["rule"],
                "dataset": item["dataset"], **verdict.model_dump(),
                "seconds": round(time.monotonic() - start, 2), "meta": meta}

    with out.open("a") as fh, ThreadPoolExecutor(max_workers=workers) as pool:
        for i, row in enumerate(pool.map(work, alerts), 1):
            fh.write(json.dumps(row) + "\n")
            fh.flush()
            print(f"  [{i}/{len(alerts)}] {row['verdict']:<13} {row['confidence']:<6} {row['rule'][:70]}")
