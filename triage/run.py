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


def verdicts_file(provider: str):
    return DATA_DIR / f"verdicts-{provider}.jsonl"


def _spread(alerts: list[dict]) -> list[dict]:
    """Interleave alerts rule by rule, so a --limit sample covers many rules."""
    by_rule: dict[str, list[dict]] = {}
    for a in alerts:
        by_rule.setdefault(a["rule"]["title"], []).append(a)
    queues = list(by_rule.values())
    ordered = []
    while queues:
        ordered += [q.pop(0) for q in queues]
        queues = [q for q in queues if q]
    return ordered


def run(provider_name: str | None = None, limit: int | None = None, workers: int = 4,
        resume: bool = True) -> None:
    provider = get_provider(provider_name)
    out = verdicts_file(provider.name)
    done: set[str] = set()
    if resume and out.exists():
        done = {json.loads(line)["alert_id"] for line in out.open()}
    alerts = _spread([a for a in load_alerts() if a["alert_id"] not in done])
    if limit:
        alerts = alerts[:limit]
    print(f"  triaging {len(alerts)} alerts with {provider.name} ({len(done)} already done)")
    es = client()

    def work(alert: dict) -> dict:
        start = time.monotonic()
        verdict, meta = provider.triage(build_context(alert, es))
        return {"alert_id": alert["alert_id"], "rule": alert["rule"]["title"],
                "dataset": alert["dataset"], **verdict.model_dump(),
                "seconds": round(time.monotonic() - start, 2), "meta": meta}

    with out.open("a") as fh, ThreadPoolExecutor(max_workers=workers) as pool:
        for i, row in enumerate(pool.map(work, alerts), 1):
            fh.write(json.dumps(row) + "\n")
            fh.flush()
            print(f"  [{i}/{len(alerts)}] {row['verdict']:<13} {row['confidence']:<6} {row['rule'][:70]}")
