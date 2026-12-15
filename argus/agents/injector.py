"""Injector — active injection testing, starting with SQL injection.

Three complementary SQLi techniques per parameter:
  * error-based   — inject a quote, look for database error signatures
  * boolean-based — compare a true vs false predicate response
  * time-based    — inject a sleep and measure the response delay
Also a light command-injection time probe. Designed to be safe and bounded: it
only touches the target it was pointed at, with capped payloads and concurrency.
"""

from __future__ import annotations

import re
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse

from argus.agents.base import AgentReport, AttackContext, BaseAgent, Endpoint, build_http_poc
from argus.agents.control import differential_confirm
from argus.models import Finding, Severity

# Database error signatures (error-based SQLi).
_SQL_ERRORS = re.compile(
    r"(SQL syntax.*MySQL|valid MySQL result|PostgreSQL.*ERROR|pg_query\(\)|"
    r"SQLite/JDBCDriver|sqlite3\.|SQLITE_ERROR|near \".*\": syntax error|"
    r"Unclosed quotation mark|quoted string not properly terminated|"
    r"ORA-[0-9]{5}|Microsoft OLE DB Provider for SQL Server|"
    r"Warning.*\Wmysqli?_|System\.Data\.SqlClient\.SqlException)",
    re.IGNORECASE,
)

_ERROR_PAYLOADS = ["'", '"', "')", "';"]
# AND-based true/false pair. The old TRUE payload was an OR tautology, which
# sqlmap only allows at --risk 3: inside an UPDATE/DELETE it can touch every
# row of the user's own database. AND can only narrow a query, never widen it.
_BOOL_TRUE = "' AND '1'='1"
_BOOL_FALSE = "' AND '1'='2"
# Time-based: ~3s sleep across common engines.
_TIME_PAYLOADS = [
    "1' AND SLEEP(3)-- -",          # MySQL
    "1'; SELECT pg_sleep(3)-- -",   # PostgreSQL
    "1' AND 1=(SELECT 1 FROM PG_SLEEP(3))-- -",
]
_TIME_THRESHOLD = 2.5

# Common parameter names to try when an endpoint exposes none.
_GUESS_PARAMS = ["id", "q", "search", "name", "user", "query", "page", "category"]

# Static assets can't carry an injection and only crowd out real targets under
# the work cap — a JS-heavy or authenticated app (DVWA) surfaces dozens of
# .css/.png/.js URLs the crawl picked up from <link>/<img>/<script> tags.
_STATIC_SUFFIXES = (
    ".css", ".js", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webp", ".pdf",
)


def _is_static_asset(url: str) -> bool:
    return urlparse(url).path.lower().rstrip("/").endswith(_STATIC_SUFFIXES)


def _with_param(url: str, param: str, value: str, base_params: dict | None = None) -> str:
    parsed = urlparse(url)
    qs = parse_qs(parsed.query)
    if base_params:
        qs.update({k: [v] for k, v in base_params.items()})
    qs[param] = [value]
    new_q = urlencode({k: v[0] for k, v in qs.items()})
    return urlunparse(parsed._replace(query=new_q))


class Injector(BaseAgent):
    name = "Injector"
    description = "SQL & command injection"

    async def run(self, ctx: AttackContext) -> AgentReport:
        report = AgentReport(agent=self.name, status="running")
        targets = self._targets(ctx)
        if not targets:
            ctx.emit(self.name, "no injectable parameters discovered")
            report.status = "complete"
            return report

        seen_vuln: set[str] = set()
        for ep, param in targets:
            sig = f"{ep.url}::{param}"
            if sig in seen_vuln:
                continue
            ctx.emit(self.name, f"testing {param} on {self._short(ep.url)} …")

            if await self._error_based(ctx, ep, param):
                seen_vuln.add(sig)
                continue
            if await self._time_based(ctx, ep, param):
                seen_vuln.add(sig)
                continue
            await self._boolean_based(ctx, ep, param, seen_vuln, sig)

        report.requests_sent = ctx.requests_sent
        report.findings = len([f for f in ctx.findings if f.detector.startswith("injector")])
        report.status = "complete"
        ctx.emit(self.name, f"sweep complete — {len(seen_vuln)} confirmed", "ok")
        return report

    # ------------------------------------------------------------------ #
    def _targets(self, ctx: AttackContext) -> list[tuple[Endpoint, str]]:
        # Endpoints that declared their own params (from a real form/query) are
        # the strongest injection candidates — test them before falling back to
        # guessed params on bare endpoints, so the work cap never spends itself
        # on static assets or guesses before reaching a known parameter.
        declared: list[tuple[Endpoint, str]] = []
        guessed: list[tuple[Endpoint, str]] = []
        for ep in ctx.endpoint_list():
            if ep.method not in ("GET", "POST"):
                continue
            if _is_static_asset(ep.url):
                continue
            if ep.params:
                declared.extend((ep, p) for p in ep.params)
            else:
                guessed.extend((ep, p) for p in _GUESS_PARAMS[:4])
        return (declared + guessed)[:120]  # bound total work, real params first

    @staticmethod
    def _siblings(ep: Endpoint, param: str) -> dict[str, str]:
        """Benign filler for the endpoint's *other* params so the target
        actually reaches the vulnerable code path. Many real forms guard on a
        submit button being present (DVWA's sqli/exec pages check
        ``isset($_GET['Submit'])``); fuzzing only the injectable param while
        omitting its siblings means the query never runs and the bug is
        invisible. The value is irrelevant — only presence matters — so a
        harmless "1" is safe and won't itself trip a detector."""
        return {p: "1" for p in (ep.params or []) if p != param}

    async def _error_based(self, ctx: AttackContext, ep: Endpoint, param: str) -> bool:
        siblings = self._siblings(ep, param)
        for payload in _ERROR_PAYLOADS:
            url = _with_param(ep.url, param, "1" + payload, base_params=siblings)
            resp = await self.get(ctx, url)
            if resp is None:
                continue
            if _SQL_ERRORS.search(resp.text or ""):
                m = _SQL_ERRORS.search(resp.text or "")
                ctx.report(Finding(
                    title="SQL injection (error-based)",
                    severity=Severity.CRITICAL,
                    category="injection",
                    detector="injector:sqli-error",
                    endpoint=f"{ep.method} {ep.url}",
                    evidence=f"param '{param}' payload {payload!r} -> DB error: {m.group(0)[:80]}",
                    description=f"Injecting into '{param}' produced a database error, proving "
                                f"unsanitised input reaches the SQL engine.",
                    exploit=f"An attacker can extract or modify data via {param}, e.g. "
                            f"UNION-based extraction or boolean/time blind exfiltration.",
                    fix="Use parameterised queries / prepared statements for this parameter.",
                    cwe="CWE-89",
                    cvss=9.8,
                    confidence="high",
                    poc=build_http_poc(ep.method, url, resp),
                ))
                return True
        return False

    async def _time_based(self, ctx: AttackContext, ep: Endpoint, param: str) -> bool:
        siblings = self._siblings(ep, param)
        # baseline timing
        base_url = _with_param(ep.url, param, "1", base_params=siblings)
        _, base_t = await self.timed_request(ctx, ep.method, base_url)
        for payload in _TIME_PAYLOADS:
            url = _with_param(ep.url, param, payload, base_params=siblings)
            resp, elapsed = await self.timed_request(ctx, ep.method, url)
            if resp is not None and elapsed - base_t >= _TIME_THRESHOLD:
                # Confirm against a *fresh* baseline, not the one measured
                # once before this whole loop started — general latency drift
                # on a real target (cold cache, GC pause, a noisy upstream)
                # between then and now can push a clean response past the
                # threshold too, and reusing the stale baseline can't catch
                # that. This is a CRITICAL/9.8 finding, so a false positive
                # here is expensive.
                _, confirm_base_t = await self.timed_request(ctx, ep.method, base_url)
                _, confirm_t = await self.timed_request(ctx, ep.method, url)
                if confirm_t - confirm_base_t >= _TIME_THRESHOLD:
                    ctx.report(Finding(
                        title="SQL injection (time-based blind)",
                        severity=Severity.CRITICAL,
                        category="injection",
                        detector="injector:sqli-time",
                        endpoint=f"{ep.method} {ep.url}",
                        evidence=f"param '{param}': baseline {confirm_base_t:.2f}s vs sleep {confirm_t:.2f}s",
                        description=f"A sleep payload in '{param}' delayed the response, confirming "
                                    f"blind SQL injection.",
                        exploit="Blind boolean/time exfiltration of arbitrary data.",
                        fix="Use parameterised queries for this parameter.",
                        cwe="CWE-89",
                        cvss=9.8,
                        confidence="high",
                    ))
                    return True
        return False

    async def _boolean_based(
        self, ctx: AttackContext, ep: Endpoint, param: str, seen: set[str], sig: str
    ) -> None:
        """Boolean-blind SQLi, confirmed with a negative control.

        ``1`` is the original value. ``1' AND '1'='1`` is the benign variant: if
        the parameter is injectable it is logically identical to the original,
        so the page must not change. ``1' AND '1'='2`` is the probe: it must
        change the page. Requiring *both* — on a noise-masked comparison,
        twice — rules out pages that simply vary between loads and parameters
        that treat any unusual value as "not found". The old test reported a
        >60-byte length difference between two requests and nothing else.
        """
        siblings = self._siblings(ep, param)

        def fetch(value: str):
            return lambda: self.get(ctx, _with_param(ep.url, param, value, base_params=siblings))

        result = await differential_confirm(
            fetch("1"), fetch("1" + _BOOL_TRUE), fetch("1" + _BOOL_FALSE)
        )
        if not result.confirmed:
            return
        seen.add(sig)
        ctx.report(Finding(
            title="SQL injection (boolean-based blind)",
            severity=Severity.HIGH,
            category="injection",
            detector="injector:sqli-bool",
            endpoint=f"{ep.method} {ep.url}",
            evidence=f"param '{param}': {result.evidence()}",
            description=f"A logically-true SQL predicate in '{param}' leaves the page unchanged while "
                        f"a false one changes it, on repeated noise-masked comparisons — "
                        f"boolean-based blind SQL injection.",
            exploit="Bit-by-bit data exfiltration via boolean conditions.",
            fix="Use parameterised queries for this parameter.",
            cwe="CWE-89",
            cvss=8.6,
            confidence="high",
            metadata={"negative_control": "passed",
                      "benign_similarity": round(result.benign_similarity, 3),
                      "probe_similarity": round(result.probe_similarity, 3)},
        ))

    @staticmethod
    def _short(url: str) -> str:
        p = urlparse(url)
        return (p.path or "/") + ("?" + p.query if p.query else "")
