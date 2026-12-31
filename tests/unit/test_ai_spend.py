"""The spending limit for paid AI models (argus/llm/spend.py)."""

from __future__ import annotations

import httpx
import pytest

from argus.config.settings import Settings
from argus.llm import spend
from argus.llm.provider import (
    MAX_ANSWER,
    BaseProvider,
    ClaudeProvider,
    FallbackProvider,
    LLMError,
    LLMResult,
    build_provider,
    get_provider,
)
from argus.llm.spend import Budget, LimitReached, Metered


@pytest.fixture(autouse=True)
def fresh_run():
    spend.new_run()
    yield
    spend.new_run()


class Fake(BaseProvider):
    name = "claude"

    def __init__(self, model="claude-opus-5-5", used=(1000, 1000), error=None):
        super().__init__(model)
        self.used, self.error, self.asked = used, error, 0

    def complete(self, system, user, *, json_mode=False):
        self.asked += 1
        if self.error:
            raise self.error
        return LLMResult("ok", self.name, self.model, *self.used)


def test_cost_comes_from_the_tokens_the_provider_counted():
    b = Budget(5.0)
    Metered(Fake(used=(1_000, 2_000)), b).complete("s", "u")
    assert b.spent == pytest.approx((1_000 * 4 + 2_000 * 20) / 1e6)
    assert b.to_dict()["calls"] == 1


def test_a_call_that_could_go_over_is_never_sent():
    inner, b = Fake(), Budget(0.10)  # one Opus answer can cost up to $0.32
    with pytest.raises(LimitReached):
        Metered(inner, b).complete("s", "u")
    assert inner.asked == 0 and b.stopped and b.spent == 0


def test_total_never_passes_the_limit():
    b = Budget(1.0)
    p = Metered(Fake(used=(2_000, MAX_ANSWER)), b)
    with pytest.raises(LimitReached):
        for _ in range(50):
            p.complete("s", "u" * 6_000)
    assert 0.5 < b.spent <= 1.0


def test_no_limit_never_stops():
    b = Budget(None)
    for _ in range(20):
        Metered(Fake(used=(10_000, 16_000)), b).complete("s", "u")
    assert not b.stopped and b.spent > 5


def test_unknown_model_counts_as_an_expensive_one():
    b = Budget(5.0)
    Metered(Fake(model="something-new"), b).complete("s", "u")
    known = Budget(5.0)
    Metered(Fake(), known).complete("s", "u")
    assert b.spent > known.spent


def test_missing_token_counts_fall_back_to_an_estimate():
    b = Budget(5.0)
    Metered(Fake(used=(None, None)), b).complete("s" * 300, "u" * 300)
    assert b.spent > 0


def test_failed_calls():
    refused = LLMError("rejected")
    b = Budget(5.0)
    with pytest.raises(LLMError):
        Metered(Fake(error=refused), b).complete("s", "u")
    assert b.spent == 0 and b._held == 0  # a rejected request costs nothing

    late = LLMError("timed out")
    late.__cause__ = httpx.ReadTimeout("slow")
    with pytest.raises(LLMError):
        Metered(Fake(error=late), b).complete("s", "u")
    assert b.spent > 0.3  # it may have been answered, and billed, all the same


def test_a_declined_claude_request_is_still_counted(monkeypatch):
    body = {"stop_reason": "refusal", "content": [], "usage": {"input_tokens": 1000, "output_tokens": 10}}
    monkeypatch.setattr(httpx, "post", lambda url, **kw: httpx.Response(200, json=body, request=httpx.Request("POST", url)))
    b = Budget(5.0)
    with pytest.raises(LLMError):
        Metered(ClaudeProvider("k", "claude-opus-5-5"), b).complete("s", "u")
    assert b.spent == pytest.approx((1000 * 4 + 10 * 20) / 1e6)


def test_free_local_model_takes_over_at_the_limit():
    local = Fake(model="qwen")
    local.name = "local"
    chain = FallbackProvider([Metered(Fake(), Budget(0.0)), local])
    assert chain.complete("s", "u").model == "qwen"


def _settings(**ai):
    return Settings({"provider": {"preferred": "groq"}, "local": {"model": ""}, "cloud": {"groq_key": "k"}, "ai": ai})


def test_every_model_set_up_in_one_run_shares_one_budget():
    a, b = get_provider(_settings(limit_usd=1.5)), get_provider(_settings(limit_usd=1.5))
    assert a.budget is b.budget and a.budget.limit == 1.5
    spend.new_run()
    assert get_provider(_settings(limit_usd=1.5)).budget is not a.budget


@pytest.mark.parametrize("raw, limit", [
    (0, 0.0), (0.5, 0.5), ("3", 3.0), ("none", None), ("abc", 2.0), (-1, 2.0), (float("inf"), 2.0), (float("nan"), 2.0)])
def test_unreadable_limit_means_the_default_never_no_limit(raw, limit):
    assert _settings(limit_usd=raw).ai_limit == limit


def test_default_models_all_have_a_price():
    from argus.config.defaults import DEFAULT_CLOUD_MODELS

    assert set(DEFAULT_CLOUD_MODELS.values()) <= set(spend.PRICES)


def test_config_command_saves_the_limit(tmp_path, monkeypatch):
    import typer

    from argus.commands.config_cmd import run_config
    from argus.config import load_settings

    monkeypatch.setenv("ARGUS_CONFIG", str(tmp_path / "config.toml"))
    for said, limit in (("0.75", 0.75), ("$3", 3.0), ("none", None)):
        run_config(None, None, None, False, ai_limit=said)
        assert load_settings().ai_limit == limit
    for bad in ("lots", "-1", "inf", "nan"):
        with pytest.raises(typer.Exit):
            run_config(None, None, None, False, ai_limit=bad)
    assert load_settings().ai_limit is None


def test_result_says_what_it_cost_and_that_it_stopped_once():
    from argus.models import ScanResult
    from argus.pipeline import _merge_scan, _note_ai_cost
    from argus.state import _deserialize

    b = spend.budget(0.40)
    p = Metered(Fake(used=(1_000, 5_000)), b)
    p.complete("s", "u")
    with pytest.raises(LimitReached):
        p.complete("s", "u")
    scan, attack = ScanResult(target="t"), ScanResult(target="t")
    _note_ai_cost(scan)
    _merge_scan(attack, scan)
    _note_ai_cost(attack)
    assert len(attack.errors) == 1 and "$0.40" in attack.errors[0]
    back = _deserialize(attack.to_dict())
    assert back.ai_cost["usd"] == pytest.approx(0.104) and back.ai_cost["stopped"]


def test_a_free_run_mentions_no_cost():
    from argus.models import ScanResult
    from argus.pipeline import _note_ai_cost

    r = ScanResult(target="t")
    _note_ai_cost(r)
    assert r.ai_cost is None and r.errors == []


@pytest.mark.parametrize("name", ["groq", "openrouter", "claude", "gemini"])
def test_the_longest_possible_answer_is_capped_or_budgeted_for(name, monkeypatch):
    sent = {}

    def post(url, json=None, **kw):
        sent.update(json)
        return httpx.Response(500, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx, "post", post)
    monkeypatch.setattr("time.sleep", lambda s: None)
    p = build_provider(name, Settings({"cloud": {f"{name}_key": "k"}}))
    with pytest.raises(LLMError):
        p.complete("s", "u")
    cap = sent.get("max_tokens") or sent.get("generationConfig", {}).get("maxOutputTokens")
    assert p.most_written == (cap or 65_536)
    assert (cap is None) == (name == "groq")


def test_default_limit_lets_every_provider_answer_even_with_an_unlisted_model():
    from argus.config.defaults import DEFAULT_CONFIG

    for name in ("groq", "openrouter", "claude", "gemini"):
        p = build_provider(name, Settings({"cloud": {f"{name}_key": "k", f"{name}_model": "not-in-the-list"}}))
        read, written = spend.price_of("not-in-the-list", name)
        assert (8_000 * read + p.most_written * written) / 1e6 < DEFAULT_CONFIG["ai"]["limit_usd"]
