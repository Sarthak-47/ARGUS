"""Negative-control confirmation for differential web checks.

Several checks decide "vulnerable" by noticing that two responses differ — a
true vs false SQL predicate, an owner's vs another user's object id. On its
own, "the responses differ" is a weak signal: real pages carry CSRF tokens,
timestamps, nonces, ads and counters that change on every load, so a
length-difference test fires on pages that were never injectable.

:func:`differential_confirm` turns that into a controlled experiment, after
the approach sqlmap uses (compare against the *original* page, after learning
which parts are dynamic) and ZAP's control-pair rules:

1. Fetch the original request **twice** and learn the noise: every line that
   differs between two identical requests is masked from all comparisons.
2. Compare on masked, text-only content (scripts, styles and tags stripped)
   with a similarity ratio, not raw length or a short prefix.
3. Require the *benign* variant to match the original **and** the *probe*
   variant to differ from it — if the benign variant also differs, the
   difference is just the endpoint's normal behaviour, not the vulnerability.
4. Repeat the probe/benign pair and require the same verdict every time.

Only then is the finding reported, and it is marked ``negative_control:
passed`` with the measured similarities as evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from difflib import SequenceMatcher
from typing import Awaitable, Callable

import httpx

_SCRIPT_STYLE = re.compile(r"(?is)<(script|style)\b.*?</\1\s*>")
_TAG = re.compile(r"(?s)<[^>]+>")
_WS = re.compile(r"[ \t]+")

# Benign must look like the original; the probe must clearly not.
SAME_AT_LEAST = 0.95
DIFFERENT_BELOW = 0.90
_MAX_CHARS = 20_000

Fetch = Callable[[], Awaitable["httpx.Response | None"]]


def _text_lines(body: str) -> list[str]:
    text = _TAG.sub("\n", _SCRIPT_STYLE.sub(" ", body[:_MAX_CHARS]))
    return [ln for ln in (_WS.sub(" ", raw).strip() for raw in text.splitlines()) if ln]


@dataclass(frozen=True)
class Noise:
    """What changes between two loads of the same request.

    ``templates`` are (prefix, suffix) pairs learned from a line that changed
    in place — ``csrf 0001`` vs ``csrf 0002`` gives ("csrf 000", "") — so the
    *next* load's fresh token is recognised as noise too. ``exact`` holds lines
    that appeared or vanished wholesale.
    """

    templates: frozenset[tuple[str, str]] = frozenset()
    exact: frozenset[str] = frozenset()

    def masks(self, line: str) -> bool:
        if line in self.exact:
            return True
        return any(
            len(line) >= len(pre) + len(suf) and line.startswith(pre) and line.endswith(suf)
            for pre, suf in self.templates
        )


def _common_prefix_len(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


def noise_lines(first: str, second: str) -> Noise:
    """Learn what varies between two fetches of the very same request."""
    a, b = _text_lines(first), _text_lines(second)
    templates: set[tuple[str, str]] = set()
    exact: set[str] = set()
    for op, i1, i2, j1, j2 in SequenceMatcher(None, a, b, autojunk=False).get_opcodes():
        if op == "equal":
            continue
        left, right = a[i1:i2], b[j1:j2]
        for x, y in zip(left, right):
            pre = _common_prefix_len(x, y)
            suf = _common_prefix_len(x[pre:][::-1], y[pre:][::-1])
            if pre + suf >= 3:
                templates.add((x[:pre], x[len(x) - suf:] if suf else ""))
            else:
                exact.update((x, y))
        exact.update(left[len(right):])
        exact.update(right[len(left):])
    return Noise(frozenset(templates), frozenset(exact))


def _masked(body: str, noise: Noise) -> str:
    return "\n".join(ln for ln in _text_lines(body) if not noise.masks(ln))


def similarity(a: str, b: str, noise: Noise | None = None) -> float:
    """Similarity of two bodies (0-1) after masking ``noise``."""
    noise = noise or Noise()
    ma, mb = _masked(a, noise), _masked(b, noise)
    if not ma and not mb:
        return 1.0
    return SequenceMatcher(None, ma, mb, autojunk=False).ratio()


@dataclass
class ControlResult:
    confirmed: bool
    reason: str
    benign_similarity: float = 0.0
    probe_similarity: float = 0.0

    def evidence(self) -> str:
        return (f"negative control: benign variant {self.benign_similarity:.2f} similar to the "
                f"original, probe {self.probe_similarity:.2f} (needs ≥{SAME_AT_LEAST} and "
                f"<{DIFFERENT_BELOW}); verdict held on repeat")


async def differential_confirm(
    fetch_original: Fetch,
    fetch_benign: Fetch,
    fetch_probe: Fetch,
    *,
    repeats: int = 2,
) -> ControlResult:
    """Confirm that ``probe`` changes the response while ``benign`` does not.

    All three fetchers must issue the *same* request shape, differing only in
    the tested value. Any failed request means "not confirmed" — never guess.
    """
    o1, o2 = await fetch_original(), await fetch_original()
    if o1 is None or o2 is None:
        return ControlResult(False, "original request failed")
    noise = noise_lines(o1.text or "", o2.text or "")
    base = o1.text or ""

    benign_sim = probe_sim = 0.0
    for _ in range(max(1, repeats)):
        benign, probe = await fetch_benign(), await fetch_probe()
        if benign is None or probe is None:
            return ControlResult(False, "control request failed")
        if benign.status_code != o1.status_code:
            return ControlResult(False, "benign variant changed the status code")
        benign_sim = similarity(base, benign.text or "", noise)
        probe_sim = similarity(base, probe.text or "", noise)
        if benign_sim < SAME_AT_LEAST:
            return ControlResult(False, "benign variant already differs from the original",
                                 benign_sim, probe_sim)
        if probe.status_code == o1.status_code and probe_sim >= DIFFERENT_BELOW:
            return ControlResult(False, "probe does not change the response", benign_sim, probe_sim)
    return ControlResult(True, "probe differs, benign matches, on every repeat", benign_sim, probe_sim)
