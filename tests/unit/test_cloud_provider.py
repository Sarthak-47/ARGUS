"""Cloud provider model selection + availability.

Groq decommissioned ``llama-3.1-70b-versatile`` while the API key stayed valid,
which silently broke every Groq scan and showed a misleading "reachable" in
``argus status``. These guard the fix: a config-overridable cloud model, and an
``available()`` that verifies the model is actually served."""

from __future__ import annotations

import httpx

from argus.config.defaults import DEFAULT_CLOUD_MODELS
from argus.config.settings import Settings
from argus.llm.provider import OpenAICompatProvider, build_provider


def test_default_cloud_models_are_current():
    # The exact string that was decommissioned must never be the default again.
    assert DEFAULT_CLOUD_MODELS["groq"] != "llama-3.1-70b-versatile"
    # Every model a provider has retired out from under a default.
    retired = {"llama-3.1-70b-versatile", "gemini-1.5-flash", "gemini-2.0-flash",
               "claude-3-5-sonnet-latest", "meta-llama/llama-3.1-70b-instruct"}
    assert not retired & set(DEFAULT_CLOUD_MODELS.values())


def test_cloud_model_falls_back_to_default():
    s = Settings({"cloud": {"groq_key": "k"}})
    assert s.cloud_model("groq") == DEFAULT_CLOUD_MODELS["groq"]


def test_cloud_model_config_override_wins():
    # The escape hatch for a future rotation: set the model in config, no release.
    s = Settings({"cloud": {"groq_key": "k", "groq_model": "openai/gpt-oss-120b"}})
    assert s.cloud_model("groq") == "openai/gpt-oss-120b"


def test_build_provider_uses_configured_cloud_model():
    s = Settings({"cloud": {"groq_key": "k", "groq_model": "qwen/qwen3.8-27b"}})
    p = build_provider("groq", s)
    assert p.model == "qwen/qwen3.8-27b"


class _Resp:
    def __init__(self, status, data):
        self.status_code = status
        self._data = data

    def json(self):
        return self._data


def test_available_true_when_model_is_served(monkeypatch):
    p = OpenAICompatProvider("groq", "k", "openai/gpt-oss-20b",
                             "https://api.groq.com/openai/v1/chat/completions")
    monkeypatch.setattr(httpx, "get",
                        lambda *a, **k: _Resp(200, {"data": [{"id": "openai/gpt-oss-20b"}]}))
    assert p.available() is True


def test_available_false_when_model_decommissioned(monkeypatch):
    """The exact bug: key valid, model gone."""
    p = OpenAICompatProvider("groq", "k", "llama-3.1-70b-versatile",
                             "https://api.groq.com/openai/v1/chat/completions")
    monkeypatch.setattr(httpx, "get",
                        lambda *a, **k: _Resp(200, {"data": [{"id": "openai/gpt-oss-20b"}]}))
    assert p.available() is False


def test_available_no_key_is_false():
    p = OpenAICompatProvider("groq", "", "openai/gpt-oss-20b",
                             "https://api.groq.com/openai/v1/chat/completions")
    assert p.available() is False


def test_available_tolerates_network_error(monkeypatch):
    """Offline/transient must not report a configured provider as unavailable."""
    def _boom(*a, **k):
        raise httpx.ConnectError("offline")

    p = OpenAICompatProvider("groq", "k", "openai/gpt-oss-20b",
                             "https://api.groq.com/openai/v1/chat/completions")
    monkeypatch.setattr(httpx, "get", _boom)
    assert p.available() is True


class _PostResp:
    status_code = 200

    def __init__(self, data):
        self._data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self._data


def test_claude_payload_has_no_sampling_params_and_room_for_thinking(monkeypatch):
    from argus.llm.provider import ClaudeProvider

    sent = {}

    def fake_post(url, json=None, headers=None, timeout=None):
        sent.update(json=json, headers=headers)
        return _PostResp({"stop_reason": "end_turn", "content": [{"type": "text", "text": "{}"}]})

    monkeypatch.setattr("argus.llm.provider.httpx.post", fake_post)
    ClaudeProvider("k", "claude-opus-5-5").complete("s", "u", json_mode=True)
    # Claude 4.7+ return HTTP 400 on a non-default temperature.
    assert "temperature" not in sent["json"]
    assert sent["json"]["max_tokens"] >= 16000
    assert sent["json"]["fallbacks"] == "default"


def test_claude_refusal_raises_so_the_chain_can_move_on(monkeypatch):
    import pytest

    from argus.llm.provider import ClaudeProvider, LLMError

    monkeypatch.setattr("argus.llm.provider.httpx.post",
                        lambda *a, **k: _PostResp({"stop_reason": "refusal", "content": []}))
    with pytest.raises(LLMError):
        ClaudeProvider("k", "claude-opus-5-5").complete("s", "u")


def test_gemini_key_goes_in_header_not_url(monkeypatch):
    from argus.llm.provider import GeminiProvider

    sent = {}

    def fake_post(url, json=None, headers=None, timeout=None):
        sent.update(url=url, headers=headers)
        return _PostResp({"candidates": [{"content": {"parts": [{"text": "{}"}]}}]})

    monkeypatch.setattr("argus.llm.provider.httpx.post", fake_post)
    GeminiProvider("secret-key", "gemini-3.8-flash").complete("s", "u")
    assert "secret-key" not in sent["url"]
    assert sent["headers"]["x-goog-api-key"] == "secret-key"
