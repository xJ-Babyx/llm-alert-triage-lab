"""Fetch pinned SigmaHQ rules and compile them to Lucene queries for our index."""
from __future__ import annotations

import io
import json
import tarfile
from pathlib import Path

import requests
import yaml
from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline

from .config import ROOT

SOURCES = ROOT / "detections" / "sources.yml"
VENDOR = ROOT / "detections" / "vendor"
CUSTOM = ROOT / "detections" / "custom"
COMPILED = ROOT / "detections" / "compiled" / "rules.json"
LEVELS = ["informational", "low", "medium", "high", "critical"]


def fetch_sigmahq() -> Path:
    cfg = yaml.safe_load(SOURCES.read_text())["sigmahq"]
    dest = VENDOR / f"sigma-{cfg['commit'][:12]}"
    if dest.exists():
        return dest
    url = f"https://codeload.github.com/SigmaHQ/sigma/tar.gz/{cfg['commit']}"
    print(f"  downloading SigmaHQ @ {cfg['commit'][:12]}")
    resp = requests.get(url, timeout=300)
    resp.raise_for_status()
    wanted = tuple(cfg["folders"])
    with tarfile.open(fileobj=io.BytesIO(resp.content), mode="r:gz") as tar:
        for member in tar.getmembers():
            parts = member.name.split("/", 1)
            if len(parts) != 2 or not member.isfile() or not parts[1].startswith(wanted):
                continue
            target = (dest / parts[1]).resolve()
            if not target.is_relative_to(dest.resolve()):
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tar.extractfile(member).read())
    return dest


def _rule_files() -> list[Path]:
    files = sorted(fetch_sigmahq().rglob("*.yml"))
    files += sorted(CUSTOM.rglob("*.yml"))
    return files


def build() -> list[dict]:
    cfg = yaml.safe_load(SOURCES.read_text())["sigmahq"]
    min_level = LEVELS.index(cfg.get("min_level", "low"))
    skip_status = set(cfg.get("skip_status", []))
    backend = LuceneBackend(processing_pipeline=sysmon_pipeline() + windows_logsource_pipeline())

    compiled, skipped = [], 0
    for path in _rule_files():
        try:
            collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"))
        except Exception:
            skipped += 1
            continue
        for rule in collection.rules:
            level = rule.level.name.lower() if rule.level else "informational"
            status = rule.status.name.lower() if rule.status else "experimental"
            if status in skip_status or LEVELS.index(level) < min_level:
                continue
            try:
                queries = backend.convert_rule(rule)
            except Exception:
                skipped += 1
                continue
            for query in queries:
                compiled.append(
                    {
                        "id": str(rule.id),
                        "title": rule.title,
                        "level": level,
                        "status": status,
                        "tags": [str(t) for t in rule.tags],
                        "falsepositives": list(rule.falsepositives or []),
                        "source": "custom" if CUSTOM in path.parents else "sigmahq",
                        "query": query,
                    }
                )
    COMPILED.parent.mkdir(parents=True, exist_ok=True)
    COMPILED.write_text(json.dumps(compiled, indent=1))
    print(f"  compiled {len(compiled)} rules ({skipped} could not be converted) -> {COMPILED}")
    return compiled


def load_compiled() -> list[dict]:
    if not COMPILED.exists():
        raise SystemExit("No compiled rules. Run: triage-lab build-rules")
    return json.loads(COMPILED.read_text())
