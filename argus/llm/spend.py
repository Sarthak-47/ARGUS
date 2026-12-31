"""A spending limit for paid AI models, shared by every call in one run.

Local models are free and never pass through here. A paid call is only sent if
the most it could cost still fits under the limit, and what it did cost is then
taken from the token counts in the provider's answer. When the limit is
reached, Argus carries on without the model: the findings stay, unreviewed.

The amounts are estimates from list prices. A free plan costs less than shown.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field

import httpx

from argus.llm.provider import BaseProvider, LLMError, LLMResult

# Dollars per million tokens (read, written). Checked 2026-12-31 and rounded up
# where hosts differ. Gemini: the price from 2027-01-01, when it doubles.
PRICES: dict[str, tuple[float, float]] = {
    "claude-opus-5-5": (4.0, 20.0),
    "claude-sonnet-5-5": (2.0, 10.0),
    "claude-haiku-5-5": (0.5, 2.5),
    "gemini-3.8-flash": (1.5, 7.5),
    "openai/gpt-oss-20b": (0.20, 0.50),
    "openai/gpt-oss-120b": (0.20, 0.80),
}
# A model that isn't in the list counts as an expensive one, so that the limit
# stops too early and never too late.
UNKNOWN_PRICE = (10.0, 50.0)
UNKNOWN_ON_GROQ = (5.0, 15.0)  # it only hosts open models, which cost less


class LimitReached(LLMError):
    """The next call could take the run over the user's spending limit."""


def price_of(model: str, provider: str = "") -> tuple[float, float]:
    return PRICES.get(model, UNKNOWN_ON_GROQ if provider == "groq" else UNKNOWN_PRICE)


def _tokens(*texts: str) -> int:
    """At least as many tokens as the text has: code runs at 3 to 4 letters each."""
    return sum(len(t) for t in texts) // 3 + 50


@dataclass
class Budget:
    limit: float | None  # dollars; None is no limit
    spent: float = 0.0
    calls: int = 0
    stopped: bool = False
    _held: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def hold(self, most: float) -> None:
        with self._lock:
            if self.limit is not None and self.spent + self._held + most > self.limit:
                self.stopped = True
                raise LimitReached(f"one more answer could pass the spending limit of ${self.limit:.2f} for this run")
            self._held += most

    def settle(self, most: float, cost: float) -> None:
        with self._lock:
            self._held -= most
            self.spent += cost
            self.calls += cost > 0

    def to_dict(self) -> dict:
        return {"usd": round(self.spent, 4), "limit": self.limit, "calls": self.calls, "stopped": self.stopped}


class Metered(BaseProvider):
    """A paid provider that asks the budget first and reports what it used."""

    def __init__(self, inner: BaseProvider, budget: Budget):
        super().__init__(inner.model, inner.timeout)
        self.inner, self.budget, self.name = inner, budget, inner.name

    def available(self) -> bool:
        return self.inner.available()

    def complete(self, system: str, user: str, *, json_mode: bool = False) -> LLMResult:
        read, written = price_of(self.model, self.name)
        about = _tokens(system, user)
        most = (about * read + self.inner.most_written * written) / 1e6
        self.budget.hold(most)
        cost = 0.0
        try:
            res = self.inner.complete(system, user, json_mode=json_mode)
            used_in = about if res.tokens_in is None else res.tokens_in
            used_out = _tokens(res.text) if res.tokens_out is None else res.tokens_out
            cost = (used_in * read + used_out * written) / 1e6
            return res
        except LLMError as exc:
            if isinstance(exc.__cause__, httpx.ReadTimeout):
                cost = most  # the model may have finished anyway, and that is billed
            elif exc.used:
                cost = (exc.used[0] * read + exc.used[1] * written) / 1e6
            raise
        finally:
            self.budget.settle(most, cost)


_run: Budget | None = None


def budget(limit: float | None) -> Budget:
    """This run's budget: one per process, however often a model is set up."""
    global _run
    if _run is None:
        _run = Budget(limit)
    return _run


def current() -> Budget | None:
    return _run


def new_run() -> None:
    """Start counting again, for a process that does more than one run."""
    global _run
    _run = None


def plain_limit(limit: float | None) -> str:
    return "with no spending limit" if limit is None else f"for up to ${limit:.2f} this run"
