"""Trace a proven attack back to the line of code that let it in.

A live finding only knows the address it hit. When the source is available too,
that address belongs to a handler somewhere in it, and the code scan has often
already flagged the exact line. Joining the two turns "SQL injection at
/api/orders" into "SQL injection at /api/orders, let in by api/orders.py:88".

Nothing here guesses. A trace is recorded only when the address matches a route
in the code, or when the code scan found exactly one spot with the same
weakness. Otherwise the finding stays untraced.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

from argus.config.defaults import IGNORE_DIRS
from argus.models import Finding

_MAX_BYTES = 1_500_000
_MAX_HANDLER_LINES = 80
_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".rb", ".php", ".java", ".kt", ".go"}
_VERBS = "get|post|put|patch|delete|options|head|all|any"

# Weaknesses that live in a handler. A missing header or an open CORS policy is
# set for the whole server, so tying it to one route would be made up.
_FAMILIES: tuple[frozenset[str], ...] = (
    frozenset({"89", "564", "943"}),           # SQL / NoSQL injection
    frozenset({"77", "78", "88"}),             # commands
    frozenset({"94", "95", "96", "1336"}),     # code and template injection
    frozenset({"79", "80", "116"}),            # XSS
    frozenset({"22", "23", "36", "73"}),       # path traversal
    frozenset({"918"}),                        # SSRF
    frozenset({"639", "284", "285", "862", "863", "566"}),  # access control
    frozenset({"434"}),                        # upload
    frozenset({"352"}),                        # CSRF
    frozenset({"200", "201", "213"}),          # data exposure
    frozenset({"840", "841"}),                 # business logic
    frozenset({"601"}),                        # open redirect
    frozenset({"209", "550", "755", "248"}),   # unhandled errors
)
# Set once for the app rather than in a route; matched only by the second rule.
_APP_WIDE: tuple[frozenset[str], ...] = (
    frozenset({"347", "345", "321", "326", "327", "613"}),  # tokens and signing keys
)

_ROUTES: tuple[re.Pattern[str], ...] = (
    # Flask / FastAPI / Blueprint / Django-ninja decorators
    re.compile(rf"""@\s*[\w.]+\.(?P<verb>route|{_VERBS})\s*\(\s*[rf]?['"](?P<path>/[^'"]*)['"]""", re.I),
    # Express / Fastify / Koa / Hono / Go chi-style calls
    re.compile(rf"""\b\w+\.(?P<verb>{_VERBS})\s*\(\s*['"`](?P<path>/[^'"`]*)['"`]""", re.I),
    # net/http, gorilla
    re.compile(r"""\bHandle(?:Func)?\s*\(\s*"(?:(?P<verb>[A-Z]+)\s+)?(?P<path>/[^"]*)\""""),
    # Django urls.py
    re.compile(r"""\b(?:re_)?path\s*\(\s*r?['"]\^?(?P<path>[^'"]*)['"]\s*,"""),
    # Spring
    re.compile(r"""@(?P<verb>Get|Post|Put|Patch|Delete|Request)Mapping\s*\([^)"]*"(?P<path>/[^"]*)\""""),
    # Rails / Sinatra
    re.compile(rf"""^\s*(?P<verb>{_VERBS})\s+['"](?P<path>/[^'"]*)['"]""", re.I),
)


@dataclass(frozen=True)
class Route:
    path: str
    verb: str | None      # upper case, or None when the framework accepts any
    file: str
    line: int
    end: int              # last line that can belong to this handler


def _segments(path: str) -> list[str]:
    return [s for s in path.strip("/").split("/") if s]


def _is_param(seg: str) -> bool:
    return seg.startswith((":", "*")) or seg[:1] in "{<[(" or "(?P<" in seg


def _file_route(rel: str) -> str | None:
    """The address a file serves by its position alone (Next.js, plain PHP)."""
    m = re.search(r"(?:^|/)(?:src/)?app/(.*?)/?route\.(?:ts|js|tsx|jsx)$", rel)
    if m:
        return "/" + "/".join(s for s in m.group(1).split("/") if s and not s.startswith("("))
    m = re.search(r"(?:^|/)(?:src/)?pages/(api/.*)\.(?:ts|js|tsx|jsx)$", rel)
    if m:
        return "/" + re.sub(r"/index$", "", m.group(1))
    if rel.endswith(".php"):
        return "/" + re.sub(r"(?:^|/)index\.php$", "", rel).lstrip("/")
    return None


def index_routes(root: Path) -> list[Route]:
    """Every address the code declares, with the lines its handler covers."""
    routes: list[Route] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fn in filenames:
            full = Path(dirpath) / fn
            if full.suffix.lower() not in _EXT:
                continue
            try:
                if full.stat().st_size > _MAX_BYTES:
                    continue
                lines = full.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            rel = str(full.relative_to(root)).replace("\\", "/")
            found: list[tuple[str, str | None, int]] = []
            for i, line in enumerate(lines, start=1):
                for pat in _ROUTES:
                    m = pat.search(line)
                    if not m:
                        continue
                    verb = (m.groupdict().get("verb") or "").upper()
                    any_verb = verb in ("", "ROUTE", "ALL", "ANY", "REQUEST")
                    found.append((m.group("path"), None if any_verb else verb, i))
                    break
            for n, (path, verb, line_no) in enumerate(found):
                nxt = next((f[2] for f in found[n + 1:] if f[2] > line_no), len(lines) + 1)
                routes.append(Route(path, verb, rel, line_no,
                                    min(nxt - 1, line_no + _MAX_HANDLER_LINES)))
            served = _file_route(rel)
            if served is not None and not found:
                routes.append(Route(served, None, rel, 1, len(lines) or 1))
    return routes


def _split_endpoint(endpoint: str) -> tuple[str | None, str]:
    head, _, rest = endpoint.strip().partition(" ")
    if rest and head.isupper():
        return head, urlparse(rest.split()[0]).path or "/"
    return None, urlparse(endpoint.split()[0] if endpoint.split() else "").path or "/"


def match_route(endpoint: str, routes: list[Route]) -> Route | None:
    """The route that serves ``endpoint``: same shape, fewest placeholders."""
    verb, path = _split_endpoint(endpoint)
    want = _segments(path)
    if not want:
        return None  # the home page matches everything and explains nothing
    best: tuple[int, Route] | None = None
    for r in routes:
        have = _segments(r.path.rstrip("$"))
        if len(have) != len(want) or (verb and r.verb and r.verb != verb):
            continue
        params = 0
        for a, b in zip(have, want):
            if _is_param(a):
                params += 1
            elif a.lower() != b.lower():
                break
        else:
            if params == len(have):
                continue  # all placeholders: a catch-all, not a match
            if best is None or params < best[0]:
                best = (params, r)
    return best[1] if best else None


def _cwe(finding: Finding) -> str:
    return re.sub(r"\D", "", finding.cwe or "")


def _family(finding: Finding, groups: tuple[frozenset[str], ...]) -> frozenset[str] | None:
    num = _cwe(finding)
    return next((g for g in groups if num in g), None) if num else None


def trace(finding: Finding, routes: list[Route], static: list[Finding]) -> dict | None:
    """Where the attack got in, as ``{"file", "line", "how", ...}``, or None.

    ``how`` says what the match rests on: ``"flagged"`` (the code scan flagged
    this line in the handler that answered), ``"handler"`` (the handler that
    answered) or ``"only-match"`` (the one place with this weakness).
    """
    local = _family(finding, _FAMILIES)
    wide = _family(finding, _APP_WIDE)
    group = local or wide
    if not finding.confirmed or group is None:
        return None
    same = [f for f in static if f.file and f.line and _cwe(f) in group]

    if local:
        route = match_route(finding.endpoint or "", routes)
        if route:
            hit = next((f for f in same if f.file == route.file
                        and route.line <= (f.line or 0) <= route.end), None)
            if hit:
                return {"file": hit.file, "line": hit.line, "how": "flagged",
                        "route": route.path, "finding": hit.id}
            return {"file": route.file, "line": route.line, "how": "handler", "route": route.path}
    if len({(f.file, f.line) for f in same}) == 1:
        return {"file": same[0].file, "line": same[0].line, "how": "only-match",
                "finding": same[0].id}
    return None


def apply_trace(finding: Finding, routes: list[Route], static: list[Finding]) -> dict | None:
    """Trace ``finding`` and record it on both sides."""
    src = trace(finding, routes, static)
    if src is None:
        return None
    finding.metadata["source"] = src
    linked = next((f for f in static if f.id == src.get("finding")), None)
    if linked is not None:
        linked.metadata["proven_by"] = finding.id
    return src
