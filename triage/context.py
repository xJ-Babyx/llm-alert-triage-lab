"""Build the evidence bundle the model sees for one alert.

The model only gets what an analyst would pull first: the triggering event,
the process ancestry, and a short list of other events from the same process.
"""
from __future__ import annotations

import json

from .config import settings
from .es import client

# Fields that carry no triage value and only cost tokens.
DROP_FIELDS = {
    "@version", "tags", "Keywords", "SourceModuleType", "SourceModuleName", "EventReceivedTime",
    "RecordNumber", "ThreadID", "OpcodeValue", "Opcode", "SeverityValue", "Severity", "Version",
    "ExecutionProcessID", "ProviderGuid", "ActivityID", "EventType", "Task", "port", "host",
    "Message", "AccountType", "Domain", "UserID", "EventTime", "dataset",
}
MAX_VALUE = 1500
MAX_BUNDLE_CHARS = 20000
PROCESS_FIELDS = ("UtcTime", "Image", "CommandLine", "User", "IntegrityLevel", "ParentImage",
                  "ParentCommandLine", "Hashes", "CurrentDirectory")


def _trim(event: dict) -> dict:
    out = {}
    for key, value in event.items():
        if key in DROP_FIELDS or value in ("-", "", None):
            continue
        if isinstance(value, str) and len(value) > MAX_VALUE:
            value = value[:MAX_VALUE] + " …[truncated]"
        out[key] = value
    return out


def _process_guid(event: dict) -> str | None:
    for field in ("ProcessGuid", "SourceProcessGUID", "SourceProcessGuid"):
        if event.get(field):
            return event[field]
    return None


def _guid_from_pid(es, alert: dict) -> str | None:
    """Security log events carry a hex ProcessId but no Sysmon GUID. Map the PID
    back to the most recent Sysmon event from that PID on the same host."""
    event = alert["event"]
    pid = event.get("ProcessId") or event.get("SourceProcessId")
    host = event.get("Hostname")
    if not pid or not host:
        return None
    try:
        pid_dec = str(int(pid, 16)) if str(pid).lower().startswith("0x") else str(int(pid))
    except ValueError:
        return None
    resp = es.search(index=settings.events_index, size=1, sort=[{"@timestamp": "desc"}], query={"bool": {"filter": [
        {"term": {"dataset": alert["dataset"]}}, {"exists": {"field": "ProcessGuid"}},
        {"term": {"ProcessId": pid_dec}}, {"term": {"Hostname": host}},
        {"range": {"@timestamp": {"lte": event.get("@timestamp")}}},
    ]}})
    hits = resp["hits"]["hits"]
    return hits[0]["_source"].get("ProcessGuid") if hits else None


def _creation_event(es, dataset: str, guid: str) -> dict | None:
    resp = es.search(index=settings.events_index, size=1, query={"bool": {"filter": [
        {"term": {"dataset": dataset}}, {"term": {"EventID": "1"}}, {"term": {"ProcessGuid": guid}},
    ]}})
    hits = resp["hits"]["hits"]
    return hits[0]["_source"] if hits else None


def ancestry(es, dataset: str, guid: str | None, depth: int = 4) -> list[dict]:
    chain = []
    seen = set()
    while guid and guid not in seen and len(chain) < depth:
        seen.add(guid)
        proc = _creation_event(es, dataset, guid)
        if proc is None:
            break
        chain.append({k: proc[k] for k in PROCESS_FIELDS if k in proc})
        guid = proc.get("ParentProcessGuid")
    return chain


def related_events(es, dataset: str, guid: str | None, exclude_id: str, limit: int = 12) -> list[dict]:
    if not guid:
        return []
    resp = es.search(index=settings.events_index, size=limit, sort=[{"@timestamp": "asc"}], query={
        "bool": {
            "filter": [{"term": {"dataset": dataset}}, {"term": {"ProcessGuid": guid}}],
            "must_not": [{"ids": {"values": [exclude_id]}}],
        }
    })
    return [_trim(h["_source"]) for h in resp["hits"]["hits"]]


def build_context(alert: dict, es=None) -> dict:
    es = es or client()
    event = alert["event"]
    guid = _process_guid(event) or _guid_from_pid(es, alert)
    bundle = {
        "rule": {
            "title": alert["rule"]["title"],
            "level": alert["rule"]["level"],
            "attack_tags": [t for t in alert["rule"]["tags"] if t.startswith("attack.")],
            "known_false_positives": alert["rule"]["falsepositives"],
        },
        "triggering_event": _trim(event),
        "process_ancestry": ancestry(es, alert["dataset"], guid),
        "same_process_events": related_events(es, alert["dataset"], guid, alert["event_id"]),
    }
    # Keep each request a predictable size: drop the latest related events first.
    while len(json.dumps(bundle)) > MAX_BUNDLE_CHARS and bundle["same_process_events"]:
        bundle["same_process_events"].pop()
    return bundle
