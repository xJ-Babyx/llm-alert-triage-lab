"""Settings, read from the environment (and .env if present)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
load_dotenv(ROOT / ".env")

DATA_DIR = ROOT / "data"


@dataclass(frozen=True)
class Settings:
    es_url: str = os.getenv("ES_URL", "http://localhost:9200")
    events_index: str = os.getenv("EVENTS_INDEX", "lab-events")
    alerts_index: str = os.getenv("ALERTS_INDEX", "lab-alerts")
    provider: str = os.getenv("TRIAGE_PROVIDER", "anthropic")
    anthropic_model: str = os.getenv("ANTHROPIC_MODEL", "claude-opus-5-5")
    anthropic_effort: str = os.getenv("ANTHROPIC_EFFORT", "medium")
    ollama_url: str = os.getenv("OLLAMA_URL", "http://localhost:11434")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "qwen2.5:7b-instruct")


settings = Settings()
