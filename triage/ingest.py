"""Download OTRF Security Datasets recordings and replay them into Elasticsearch."""
from __future__ import annotations

import hashlib
import json
import zipfile
from collections.abc import Iterator
from pathlib import Path

import requests
import yaml
from elasticsearch import helpers

from .config import DATA_DIR, ROOT, settings
from .es import client, ensure_events_index

CATALOG = ROOT / "datasets" / "catalog.yml"
RAW_DIR = DATA_DIR / "raw"


def load_catalog() -> dict:
    return yaml.safe_load(CATALOG.read_text())


def download(name: str) -> Path:
    """Fetch one dataset zip (cached) and return its folder of extracted files."""
    catalog = load_catalog()
    entry = next((d for d in catalog["datasets"] if d["name"] == name), None)
    if entry is None:
        raise SystemExit(f"Unknown dataset {name!r}. See datasets/catalog.yml")
    out = RAW_DIR / name
    out.mkdir(parents=True, exist_ok=True)
    archive = out / Path(entry["path"]).name
    if not archive.exists():
        url = f"{catalog['base_url']}/{entry['path']}"
        print(f"  downloading {url}")
        resp = requests.get(url, timeout=120)
        resp.raise_for_status()
        archive.write_bytes(resp.content)
    with zipfile.ZipFile(archive) as zf:
        for member in zf.namelist():
            target = (out / member).resolve()
            if not target.is_relative_to(out.resolve()):
                raise SystemExit(f"Refusing unsafe path in archive: {member}")
        zf.extractall(out)
    return out


def _flatten(obj: dict, prefix: str = "") -> dict:
    flat: dict = {}
    for key, value in obj.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            flat.update(_flatten(value, f"{name}."))
        elif isinstance(value, list):
            flat[name] = [str(v) for v in value]
        elif value is None:
            continue
        else:
            flat[name] = value if key == "@timestamp" else str(value)
    return flat


def _events(folder: Path, dataset: str) -> Iterator[dict]:
    for path in sorted(folder.rglob("*.json")):
        with path.open(encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    raw = json.loads(line)
                except json.JSONDecodeError:
                    continue
                doc = _flatten(raw)
                doc["dataset"] = dataset
                doc_id = hashlib.sha1(f"{dataset}|{line}".encode()).hexdigest()
                yield {"_index": settings.events_index, "_id": doc_id, "_source": doc}


def ingest(names: list[str], recreate: bool = False) -> None:
    es = client()
    ensure_events_index(es, recreate=recreate)
    if not names:
        names = [d["name"] for d in load_catalog()["datasets"]]
    for name in names:
        folder = download(name)
        ok, errors = helpers.bulk(es, _events(folder, name), raise_on_error=False, chunk_size=2000)
        print(f"  {name}: indexed {ok} events, {len(errors)} errors")
    es.indices.refresh(index=settings.events_index)
