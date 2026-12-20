"""Model back ends. Each returns a Verdict for one evidence bundle.

The default is Claude through the Anthropic API. A local Ollama model is kept
as an option so the two can be compared on the same alerts.
"""
from __future__ import annotations

import json
import os
from functools import lru_cache

import anthropic
import requests
from pydantic import ValidationError

from .config import ROOT, settings
from .verdict import VERDICT_SCHEMA, Verdict, fail_open

SYSTEM_PROMPT = (ROOT / "prompts" / "triage_system.md").read_text()


def _user_message(bundle: dict) -> str:
    return "Triage this alert.\n\n<alert>\n" + json.dumps(bundle, indent=1) + "\n</alert>"


def _parse(text: str) -> Verdict:
    try:
        return Verdict.model_validate_json(text)
    except ValidationError as exc:
        return fail_open(f"Model output failed validation: {exc.errors()[:1]}")


class AnthropicProvider:
    name = "anthropic"

    def __init__(self) -> None:
        # Credentials come from ANTHROPIC_API_KEY or an `ant auth login` profile.
        # TRIAGE_ANTHROPIC_API_KEY is a fallback for hosts that reserve the
        # standard name, such as some cloud sandboxes.
        api_key = os.getenv("ANTHROPIC_API_KEY") or os.getenv("TRIAGE_ANTHROPIC_API_KEY")
        self.client = anthropic.Anthropic(api_key=api_key) if api_key else anthropic.Anthropic()
        self.model = settings.anthropic_model
        self.effort = settings.anthropic_effort

    def triage(self, bundle: dict) -> tuple[Verdict, dict]:
        try:
            response = self.client.beta.messages.create(
                model=self.model,
                max_tokens=16000,
                # If the model declines (security logs can trip safety filters),
                # the API retries on its default fallback model.
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                # The system prompt is identical for every alert. It is cached once it
                # grows past the model's minimum cacheable length.
                system=[{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
                output_config={
                    "effort": self.effort,
                    "format": {"type": "json_schema", "schema": VERDICT_SCHEMA},
                },
                messages=[{"role": "user", "content": _user_message(bundle)}],
            )
        except anthropic.APIStatusError as exc:
            return fail_open(f"API error {exc.status_code}: {exc.message}"), {}
        except anthropic.APIConnectionError as exc:
            return fail_open(f"Connection error: {exc}"), {}

        usage = response.usage
        meta = {
            "model": response.model,
            "stop_reason": response.stop_reason,
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "cache_read_tokens": usage.cache_read_input_tokens or 0,
            "request_id": response._request_id,
        }
        if response.stop_reason == "refusal":
            category = response.stop_details.category if response.stop_details else None
            return fail_open(f"Model declined (category: {category})"), meta
        if response.stop_reason == "max_tokens":
            return fail_open("Model hit max_tokens"), meta
        text = next((b.text for b in response.content if b.type == "text"), "")
        return _parse(text), meta


class OllamaProvider:
    name = "ollama"

    def __init__(self) -> None:
        self.url = settings.ollama_url.rstrip("/") + "/api/chat"
        self.model = settings.ollama_model

    def triage(self, bundle: dict) -> tuple[Verdict, dict]:
        try:
            resp = requests.post(self.url, timeout=600, json={
                "model": self.model,
                "stream": False,
                "format": VERDICT_SCHEMA,
                "options": {"temperature": 0},
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": _user_message(bundle)},
                ],
            })
            resp.raise_for_status()
        except requests.RequestException as exc:
            return fail_open(f"Ollama error: {exc}"), {}
        body = resp.json()
        meta = {"model": self.model, "input_tokens": body.get("prompt_eval_count"),
                "output_tokens": body.get("eval_count")}
        return _parse(body["message"]["content"]), meta


@lru_cache
def get_provider(name: str | None = None):
    name = name or settings.provider
    if name == "anthropic":
        return AnthropicProvider()
    if name == "ollama":
        return OllamaProvider()
    raise SystemExit(f"Unknown provider {name!r}: use anthropic or ollama")
