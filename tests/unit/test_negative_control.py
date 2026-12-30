"""Negative-control confirmation (argus.agents.control) and its use in the
boolean-blind SQLi check."""

from __future__ import annotations

import itertools

import httpx
import pytest

from argus.agents.base import AttackContext, Endpoint
from argus.agents.control import differential_confirm, noise_lines, similarity
from argus.agents.injector import Injector

_counter = itertools.count()


def _page(body: str) -> str:
    # Every load carries a fresh CSRF token and timestamp — normal page noise.
    n = next(_counter)
    return f"<html><body><p>csrf {n:08x}</p><p>rendered at {n}</p>{body}</body></html>"


def _vulnerable(request: httpx.Request) -> httpx.Response:
    v = request.url.params.get("id", "")
    if v in ("1", "1' AND '1'='1"):
        return httpx.Response(200, text=_page("<h1>Item one</h1><p>A long description of item one.</p>"))
    return httpx.Response(200, text=_page("<p>No results.</p>"))


def _safe(request: httpx.Request) -> httpx.Response:
    v = request.url.params.get("id", "")
    if v == "1":
        return httpx.Response(200, text=_page("<h1>Item one</h1><p>A long description of item one.</p>"))
    return httpx.Response(200, text=_page("<p>Item not found.</p>"))


def _noisy(request: httpx.Request) -> httpx.Response:
    # Not injectable, but each load shows a different, long "recommended" block —
    # the old length-difference test reported this as SQLi.
    n = next(_counter)
    return httpx.Response(200, text=_page(f"<p>Item one</p><div>{'recommended ' * (n % 7 * 20)}</div>"))


async def _run_bool(handler) -> list:
    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    ctx = AttackContext("http://t", client=client)
    ep = Endpoint(url="http://t/items?id=1", method="GET", params=["id"])
    await Injector()._boolean_based(ctx, ep, "id", set(), "sig")
    await client.aclose()
    return ctx.findings


@pytest.mark.asyncio
async def test_boolean_sqli_confirmed_on_vulnerable_endpoint():
    [f] = await _run_bool(_vulnerable)
    assert f.detector == "injector:sqli-bool"
    assert f.confidence == "high"
    assert f.metadata["negative_control"] == "passed"
    assert "negative control" in f.evidence


@pytest.mark.asyncio
async def test_boolean_sqli_not_reported_when_benign_variant_also_differs():
    assert await _run_bool(_safe) == []


@pytest.mark.asyncio
async def test_boolean_sqli_not_reported_on_page_that_varies_between_loads():
    assert await _run_bool(_noisy) == []


@pytest.mark.asyncio
async def test_boolean_payloads_never_use_or_tautology():
    sent = []

    def spy(request):
        sent.append(str(request.url.params.get("id", "")))
        return _vulnerable(request)

    await _run_bool(spy)
    assert sent and not any(" OR " in v.upper() for v in sent)


def test_noise_lines_are_masked_from_similarity():
    a, b = _page("<p>same</p>"), _page("<p>same</p>")
    noise = noise_lines(a, b)
    assert similarity(a, b, noise) == 1.0
    assert similarity(a, _page("<p>different text entirely</p>"), noise) < 0.9


@pytest.mark.asyncio
async def test_failed_request_is_never_confirmed():
    async def ok():
        return httpx.Response(200, text="x")

    async def fail():
        return None

    assert not (await differential_confirm(ok, ok, fail)).confirmed
    assert not (await differential_confirm(fail, ok, ok)).confirmed


def test_only_high_confidence_agent_findings_count_as_confirmed():
    # report() used to stamp every finding confirmed=True.
    from argus.agents.base import AttackContext
    from argus.models import Finding, Severity

    ctx = AttackContext.__new__(AttackContext)
    ctx.findings = []
    ctx._on_event = ctx._on_progress = None
    for conf in ("high", "medium", "low"):
        ctx.report(Finding(title=conf, severity=Severity.HIGH, category="x", detector="t", confidence=conf))
    assert [f.confirmed for f in ctx.findings] == [True, False, False]
