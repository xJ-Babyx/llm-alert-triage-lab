"""Run the compiled Sigma rules over the replayed events and write alerts."""
from __future__ import annotations

import hashlib
import json
from collections import Counter

from elasticsearch import BadRequestError, helpers

from .config import DATA_DIR, settings
from .es import client, recreate_alerts_index
from .rules import load_compiled

ALERTS_FILE = DATA_DIR / "alerts.jsonl"


def alert_id(rule_id: str, event_id: str) -> str:
    return hashlib.sha1(f"{rule_id}|{event_id}".encode()).hexdigest()[:16]


def detect(max_per_rule: int = 50, datasets: list[str] | None = None) -> list[dict]:
    es = client()
    rules = load_compiled()
    alerts: list[dict] = []
    failed = 0
    for rule in rules:
        query: dict = {"query_string": {"query": rule["query"], "allow_leading_wildcard": True}}
        if datasets:
            query = {"bool": {"must": [query], "filter": [{"terms": {"dataset": datasets}}]}}
        try:
            resp = es.search(index=settings.events_index, query=query, size=max_per_rule,
                             sort=[{"@timestamp": "asc"}])
        except BadRequestError:
            failed += 1
            continue
        for hit in resp["hits"]["hits"]:
            event = hit["_source"]
            alerts.append(
                {
                    "alert_id": alert_id(rule["id"], hit["_id"]),
                    "@timestamp": event.get("@timestamp"),
                    "dataset": event.get("dataset"),
                    "rule": {k: rule[k] for k in ("id", "title", "level", "tags", "falsepositives", "source")},
                    "event_id": hit["_id"],
                    "event": event,
                }
            )
    DATA_DIR.mkdir(exist_ok=True)
    with ALERTS_FILE.open("w") as fh:
        for a in alerts:
            fh.write(json.dumps(a) + "\n")
    recreate_alerts_index(es)
    helpers.bulk(es, ({"_index": settings.alerts_index, "_id": a["alert_id"], "_source": a} for a in alerts))

    by_rule = Counter(a["rule"]["title"] for a in alerts)
    print(f"  {len(alerts)} alerts from {len(by_rule)} rules ({failed} rule queries rejected by Elasticsearch)")
    for title, n in by_rule.most_common(15):
        print(f"    {n:5}  {title}")
    return alerts


def load_alerts() -> list[dict]:
    if not ALERTS_FILE.exists():
        raise SystemExit("No alerts yet. Run: triage-lab detect")
    return [json.loads(line) for line in ALERTS_FILE.open()]
