"""Elasticsearch client and index setup."""
from __future__ import annotations

from elasticsearch import Elasticsearch

from .config import settings

# Every string is stored as a lowercase keyword. Sigma matching is
# case-insensitive, and the lowercase normalizer gives us that in Lucene.
EVENTS_MAPPING = {
    "settings": {
        "number_of_replicas": 0,
        "index.mapping.total_fields.limit": 5000,
        "analysis": {"normalizer": {"lc": {"type": "custom", "filter": ["lowercase"]}}},
    },
    "mappings": {
        "dynamic_templates": [
            {
                "strings": {
                    "match_mapping_type": "string",
                    "mapping": {"type": "keyword", "normalizer": "lc", "ignore_above": 32766},
                }
            }
        ],
        "properties": {"@timestamp": {"type": "date"}},
    },
}


def client() -> Elasticsearch:
    return Elasticsearch(settings.es_url, request_timeout=60)


def ensure_events_index(es: Elasticsearch, recreate: bool = False) -> None:
    name = settings.events_index
    if recreate and es.indices.exists(index=name):
        es.indices.delete(index=name)
    if not es.indices.exists(index=name):
        es.indices.create(index=name, **EVENTS_MAPPING)


ALERTS_MAPPING = {
    "settings": {"number_of_replicas": 0},
    "mappings": {
        "properties": {
            "@timestamp": {"type": "date"},
            "alert_id": {"type": "keyword"},
            "dataset": {"type": "keyword"},
            "event_id": {"type": "keyword"},
            "rule": {"properties": {
                "id": {"type": "keyword"}, "title": {"type": "keyword"},
                "level": {"type": "keyword"}, "tags": {"type": "keyword"},
                "source": {"type": "keyword"}, "falsepositives": {"type": "text"},
            }},
            # Raw event fields vary a lot between event types, so keep them flattened.
            "event": {"type": "flattened", "ignore_above": 8191},
        }
    },
}


def recreate_alerts_index(es: Elasticsearch) -> None:
    name = settings.alerts_index
    if es.indices.exists(index=name):
        es.indices.delete(index=name)
    es.indices.create(index=name, **ALERTS_MAPPING)
