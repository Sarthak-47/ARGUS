"""Runtime model fallback: retry on the next provider, demote a provider that
keeps failing, and never let a local-first setup spill code to the cloud."""

from __future__ import annotations

import pytest

from argus.config.settings import Settings
from argus.llm import provider as prov_mod
from argus.llm.provider import FallbackProvider, LLMError, LLMResult, get_provider


class _Stub:
    timeout = 1.0

    def __init__(self, name: str, fail: bool = False):
        self.name = name
        self.model = f"{name}-model"
        self.fail = fail
        self.calls = 0

    def available(self) -> bool:
        return True

    def complete(self, system, user, *, json_mode=False):
        self.calls += 1
        if self.fail:
            raise LLMError(f"{self.name} down")
        return LLMResult("ok", self.name, self.model)


def test_falls_through_to_next_provider_on_error():
    a, b = _Stub("groq", fail=True), _Stub("claude")
    fb = FallbackProvider([a, b])
    assert fb.complete("s", "u").provider == "claude"
    assert (a.calls, b.calls) == (1, 1)


def test_demotes_after_repeated_failures_and_reports_switch():
    a, b = _Stub("groq", fail=True), _Stub("claude")
    switches = []
    fb = FallbackProvider([a, b], on_switch=lambda old, new, exc: switches.append((old.name, new.name)))
    for _ in range(4):
        fb.complete("s", "u")
    # Two failures demote groq; the remaining calls go straight to claude.
    assert a.calls == FallbackProvider.DEMOTE_AFTER
    assert b.calls == 4
    assert switches == [("groq", "claude")]
    assert (fb.name, fb.model) == ("claude", "claude-model")


def test_transient_failure_does_not_demote():
    a, b = _Stub("groq"), _Stub("claude")
    fb = FallbackProvider([a, b])
    a.fail = True
    fb.complete("s", "u")  # one blip
    a.fail = False
    fb.complete("s", "u")
    assert fb.name == "groq"


def test_raises_when_every_provider_fails():
    fb = FallbackProvider([_Stub("groq", fail=True), _Stub("local", fail=True)])
    with pytest.raises(LLMError):
        fb.complete("s", "u")


def _settings(preferred: str, *, local_model: str = "", keys: dict | None = None) -> Settings:
    cloud = {f"{k}_key": v for k, v in (keys or {}).items()}
    return Settings({"provider": {"preferred": preferred}, "local": {"model": local_model}, "cloud": cloud})


@pytest.fixture
def ollama_up(monkeypatch):
    monkeypatch.setattr(prov_mod.OllamaProvider, "available", lambda self: True)


def test_cloud_primary_falls_back_to_other_keys_then_local(ollama_up):
    p = get_provider(_settings("groq", local_model="qwen", keys={"groq": "g", "claude": "c"}))
    assert isinstance(p, FallbackProvider)
    assert [x.name for x in p.providers] == ["groq", "claude", "local"]


def test_local_primary_never_falls_back_to_cloud(ollama_up):
    p = get_provider(_settings("local", local_model="qwen", keys={"groq": "g", "claude": "c"}))
    assert not isinstance(p, FallbackProvider)
    assert p.name == "local"


def test_local_primary_with_ollama_down_means_no_ai_not_cloud(monkeypatch):
    monkeypatch.setattr(prov_mod.OllamaProvider, "available", lambda self: False)
    assert get_provider(_settings("local", local_model="qwen", keys={"groq": "g"})) is None


def test_single_provider_is_returned_unwrapped():
    p = get_provider(_settings("groq", keys={"groq": "g"}))
    assert not isinstance(p, FallbackProvider)
    assert p.name == "groq"


def test_unreachable_ollama_is_left_out_of_cloud_chain(monkeypatch):
    monkeypatch.setattr(prov_mod.OllamaProvider, "available", lambda self: False)
    p = get_provider(_settings("groq", local_model="qwen", keys={"groq": "g", "gemini": "m"}))
    assert [x.name for x in p.providers] == ["groq", "gemini"]


def test_cloud_call_waits_out_a_rate_limit_then_succeeds(monkeypatch):
    import httpx

    from argus.llm import provider

    waits, calls = [], []
    req = httpx.Request("POST", "https://x")

    def fake_post(url, **kw):
        calls.append(url)
        if len(calls) == 1:
            return httpx.Response(429, headers={"retry-after": "7"}, request=req)
        return httpx.Response(200, json={"ok": True}, request=req)

    monkeypatch.setattr(provider.httpx, "post", fake_post)
    monkeypatch.setattr(provider, "_sleep", waits.append)
    r = provider._post("https://x", json={})
    assert r.status_code == 200 and waits == [7.0] and len(calls) == 2


def test_rate_limit_waits_are_capped_and_attempts_bounded(monkeypatch):
    import httpx

    from argus.llm import provider

    waits = []
    req = httpx.Request("POST", "https://x")
    monkeypatch.setattr(provider.httpx, "post",
                        lambda url, **kw: httpx.Response(429, headers={"retry-after": "3600"}, request=req))
    monkeypatch.setattr(provider, "_sleep", waits.append)
    r = provider._post("https://x")
    assert r.status_code == 429
    assert waits == [provider.MAX_WAIT_SECONDS] * (provider.MAX_ATTEMPTS - 1)
