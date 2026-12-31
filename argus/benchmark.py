"""Benchmark suite against known-vulnerable apps (roadmap v1.0.1).

A scanner's claims are worth nothing without a number behind them. This runs
Argus against apps whose vulnerabilities are already documented (OWASP Juice
Shop, DVWA, VAmPI, and Argus's own bundled demo target), matches the findings
it produces against a hand-curated ground truth, and reports a detection rate
and a false-positive estimate per category — not vibes.

Kinds of cases:
  - **local** (`argus_demo`): runs entirely in-process against the bundled
    `DemoServer`, no Docker/network needed — the one every dev environment can
    run, used to sanity-check the harness itself.
  - **docker** (Juice Shop, DVWA, VAmPI): pulls a well-known vulnerable image,
    runs the attack swarm against it, tears it down. Needs Docker; the
    `benchmark.yml` GitHub Actions workflow runs these on every release, since
    GitHub-hosted runners have Docker even when a local dev machine doesn't.

  - **read** (NodeGoat, VeraDemo, DjanGoat, Dokploy and others): fetches a public project
    at one fixed commit and runs only the checks that read code. Nothing is attacked
    and none of the project's code is run. Dependency look-ups stay out of it,
    because their answers change as new advisories come out.

What each app is asked about:
  - The attack cases cover the documented holes that some agent looks for.
  - The read cases cover *every* documented hole that is visible in the code,
    including kinds Argus has no check for yet. Those count as missed.
  - Dokploy is a real app, so its list is the published reports about who may do what.
    It can't be complete: another finding there may be right too.

A point has to be earned by a finding about that very hole. So a question names
the weakness, not just the agent, and the report lists which finding earned it.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from argus.models import Finding


@dataclass
class GroundTruthEntry:
    """One documented vulnerability a case's target is known to have.

    A finding matches when every criterion given here is satisfied; leave a
    criterion as ``None`` to not constrain on it. ``title_contains`` is a
    case-insensitive substring match against the finding's title.
    """

    description: str
    category: str | None = None
    detector_prefix: str | tuple[str, ...] | None = None
    cwe: str | tuple[str, ...] | None = None
    title_contains: str | None = None
    # Where the hole is: the end of the file's path, or part of the address.
    file: str | tuple[str, ...] | None = None
    endpoint_contains: str | None = None
    # The very address or procedure, for findings that list several: the end of its name.
    route: str | tuple[str, ...] | None = None

    def routes(self, f: Finding) -> set[str]:
        """The addresses in ``f`` that this hole is about."""
        want = (self.route,) if isinstance(self.route, str) else self.route or ()
        return {r for r in f.metadata.get("routes", []) for w in want
                if r == w or (r.endswith(w) and r[-len(w) - 1] in "./ ")}

    def matches(self, f: Finding) -> bool:
        if self.category is not None and f.category != self.category:
            return False
        if self.detector_prefix is not None and not f.detector.startswith(self.detector_prefix):
            return False
        if self.cwe is not None and f.cwe not in ((self.cwe,) if isinstance(self.cwe, str) else self.cwe):
            return False
        if self.file is not None and not (f.file or "").endswith(self.file):
            return False
        if self.endpoint_contains is not None and self.endpoint_contains not in (f.endpoint or ""):
            return False
        if self.route is not None and not self.routes(f):
            return False
        if self.title_contains is not None and self.title_contains.lower() not in f.title.lower():
            return False
        return True


@dataclass
class BenchmarkCase:
    name: str
    description: str
    kind: str  # "local" | "clean" | "docker" | "read"
    ground_truth: list[GroundTruthEntry]
    # read cases only: a public repository, always at the same commit.
    repo: str | None = None
    commit: str | None = None
    # False when Argus finds nothing here yet: --min-detection-rate guards against a
    # score falling, and 0 can't. The report still shows it.
    floor: bool = True
    # docker cases only:
    image: str | None = None
    container_port: int | None = None
    ready_path: str = "/"
    # A one-time POST needed before the target is usable at all (DVWA's fresh
    # container has no database until this runs) — best-effort, errors ignored.
    setup_path: str | None = None
    setup_data: dict[str, str] | None = None
    # DVWA's setup form (like its login) carries a CSRF token that must be
    # scraped from the page and posted back, or the DB is never created and
    # every page redirects to setup.php — making the whole target unusable.
    setup_csrf_field: str | None = None
    # Auth *parameters*, not a built AuthConfig — the login URL needs the
    # container's dynamically-assigned host port, only known at run time.
    auth_login_path: str | None = None
    auth_data: dict[str, str] | None = None
    auth_csrf_field: str | None = None
    # JSON-body login that returns a bearer token (a JWT API like VAmPI), plus an
    # optional second identity for cross-user BOLA testing.
    auth_login_json: bool = False
    auth_token_json_path: str | None = None
    identity_b_data: dict[str, str] | None = None
    # An extra request some apps need right after login (DVWA's per-session
    # security level defaults to "impossible" — all vulnerable pages patched —
    # until this runs on the same authenticated session).
    post_login_path: str | None = None
    post_login_data: dict[str, str] | None = None


@dataclass
class BenchmarkResult:
    case: str
    total_findings: int
    ground_truth_count: int
    detected: list[str] = field(default_factory=list)   # descriptions matched
    missed: list[str] = field(default_factory=list)      # descriptions not matched
    unmatched_findings: int = 0                          # findings matching no ground-truth entry
    duration_s: float = 0.0
    error: str | None = None
    earned_by: dict[str, str] = field(default_factory=dict)  # description -> the finding that matched it
    stated: int = 0                                      # findings Argus calls problems, not "worth checking"

    @property
    def detection_rate(self) -> float:
        if self.ground_truth_count == 0:
            return 0.0
        return len(self.detected) / self.ground_truth_count

    @property
    def unmatched_rate(self) -> float:
        if self.total_findings == 0:
            return 0.0
        return self.unmatched_findings / self.total_findings

    @property
    def is_clean_target(self) -> bool:
        """A case with no documented vulnerabilities at all — every finding it
        produces is, by definition, a false positive. ``detection_rate`` is
        meaningless here (0/0); ``total_findings`` is the real signal."""
        return self.ground_truth_count == 0

    def to_dict(self) -> dict:
        return {
            "case": self.case,
            "is_clean_target": self.is_clean_target,
            "detection_rate": round(self.detection_rate, 3),
            "detected": len(self.detected), "ground_truth_count": self.ground_truth_count,
            "missed": self.missed,
            "total_findings": self.total_findings,
            "false_positives": self.total_findings if self.is_clean_target else None,
            "stated_as_problems": self.stated,
            "earned_by": self.earned_by,
            "unmatched_findings": self.unmatched_findings,
            "unmatched_rate": round(self.unmatched_rate, 3),
            "duration_s": round(self.duration_s, 1),
            "error": self.error,
        }


def score(findings: list[Finding], ground_truth: list[GroundTruthEntry],
          earned_by: dict[str, str] | None = None) -> tuple[list[str], list[str], int]:
    """Greedily match findings to ground-truth entries (each entry consumed at
    most once). A finding that lists several addresses can earn one point per
    address, for holes that name theirs. Returns (detected_descriptions,
    missed_descriptions, unmatched_finding_count)."""
    remaining = list(ground_truth)
    detected: list[str] = []
    used_findings: set[int] = set()
    used_routes: dict[int, set[str]] = {}
    for entry in ground_truth:
        for i, f in enumerate(findings):
            if i in used_findings and i not in used_routes:
                continue
            if entry.matches(f):
                if entry.route is None:
                    if i in used_findings:
                        continue
                elif not (fresh := entry.routes(f) - used_routes.get(i, set())):
                    continue
                else:
                    used_routes.setdefault(i, set()).update(fresh)
                detected.append(entry.description)
                if earned_by is not None:
                    earned_by[entry.description] = f"{f.title} ({f.location})"
                used_findings.add(i)
                remaining.remove(entry)
                break
    missed = [e.description for e in remaining]
    unmatched = len(findings) - len(used_findings)
    return detected, missed, unmatched


# --------------------------------------------------------------------------- #
# the always-runnable local case
# --------------------------------------------------------------------------- #
_ARGUS_DEMO_GROUND_TRUTH = [
    # Note: the demo source deliberately splits its AWS/Stripe-looking literals
    # across a string concatenation (e.g. 'AKIA' + 'IOSFODNN7EXAMPLE') so this
    # repo itself never contains a contiguous, push-protection-triggering
    # secret — so those two specifically can never fire as their own named-format
    # findings here. JWT_SECRET is a genuine single-literal secret and does.
    GroundTruthEntry("Hardcoded JWT signing secret (generic secret pattern)",
                     detector_prefix="secrets", title_contains="generic secret"),
    GroundTruthEntry("SQL injection via string-built query", cwe="CWE-89"),
    GroundTruthEntry("OS command injection via shell=True", cwe="CWE-78"),
    GroundTruthEntry("Weak hash algorithm (MD5)", category="crypto"),
    GroundTruthEntry("Unsafe yaml.load", cwe="CWE-502"),
    GroundTruthEntry("Flask debug mode enabled", title_contains="debug"),
    GroundTruthEntry("Reflected XSS (attack-confirmed)", detector_prefix="xsshunter"),
    GroundTruthEntry("SSRF via server-side fetch (attack-confirmed)", detector_prefix="ssrfprober"),
    GroundTruthEntry("SQL injection (attack-confirmed, error-based)", detector_prefix="injector"),
    GroundTruthEntry("JWT signed with a weak/guessable secret", detector_prefix="authbreaker:jwt-weak-secret"),
    GroundTruthEntry("Permissive CORS (reflects Origin + credentials)", detector_prefix="headerpoker"),
    GroundTruthEntry("IDOR on /api/orders/<id>", detector_prefix="idorhunter"),
    GroundTruthEntry("Path traversal via /download?file=", detector_prefix="fileattacker"),
    GroundTruthEntry("GraphQL introspection enabled", detector_prefix="graphqlagent"),
]


class _CleanSPAHandler(BaseHTTPRequestHandler):
    """Serves the exact same HTML body with HTTP 200 for *every* path — a
    minimal, faithful reproduction of the Netlify/Vercel/any-client-routed-app
    catch-all fallback that caused ReconBot/CrawlerBot/AuthzTester/HeaderPoker
    to manufacture dozens of fake findings on a real site (see CHANGELOG
    v1.2.12). There is nothing vulnerable here — zero findings is the only
    correct result, and this case exists specifically so a future regression
    of that bug class fails a benchmark run instead of needing to be
    rediscovered by hand against someone's real production site again."""

    _BODY = (
        b"<!doctype html><html><head><title>Clean SPA</title></head>"
        b"<body><div id=\"root\">Nothing to see here \xe2\x80\x94 every route "
        b"renders this same client-side app shell.</div></body></html>"
    )

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(self._BODY)))
        # A genuinely clean target needs real security headers too — a first
        # version of this fixture omitted them and (correctly) tripped
        # ReconBot's "missing security headers" and CSRFHunter's clickjacking
        # checks. Those were true positives against a badly-configured
        # fixture, not false positives in Argus; the fix belongs here; not in
        # the detectors.
        self.send_header("Content-Security-Policy", "default-src 'self'")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Strict-Transport-Security", "max-age=63072000")
        self.end_headers()
        self.wfile.write(self._BODY)

    def log_message(self, *a):  # quiet — this runs on every benchmark invocation
        pass


class _CleanSPAServer:
    """Threaded clean-target server on an ephemeral localhost port — mirrors
    argus.demo.target.DemoServer's shape."""

    def __init__(self, host: str = "127.0.0.1"):
        self._httpd = ThreadingHTTPServer((host, 0), _CleanSPAHandler)
        self.host = host
        self.port = self._httpd.server_address[1]
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}"

    def start(self) -> "_CleanSPAServer":
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        time.sleep(0.2)
        return self

    def stop(self) -> None:
        try:
            self._httpd.shutdown()
            self._httpd.server_close()
        except Exception:  # noqa: BLE001
            pass


def _run_local_clean_spa() -> list[Finding]:
    from argus.llm.orchestrator import run_attack_sync

    server = _CleanSPAServer().start()
    try:
        findings, _reports, _eps = run_attack_sync(server.url, use_callback=False)
        return findings
    finally:
        server.stop()


def _run_local_demo() -> list[Finding]:
    import shutil
    import tempfile

    from argus.demo.target import SAMPLE_FILES, DemoServer
    from argus.llm.orchestrator import run_attack_sync
    from argus.scanner import rules_builtin, secrets

    findings: list[Finding] = []
    tmp_dir = Path(tempfile.mkdtemp(prefix="argus-bench-"))
    try:
        for name, content in SAMPLE_FILES.items():
            (tmp_dir / name).write_text(content, encoding="utf-8")
        findings.extend(rules_builtin.scan_rules(tmp_dir))
        findings.extend(secrets.scan_secrets(tmp_dir))
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)

    server = DemoServer().start()
    try:
        # use_callback=True (the real default): SSRFProber's confirmed detection
        # is callback-based, so disabling it would understate real detection.
        attack_findings, _reports, _eps = run_attack_sync(server.url, use_callback=True)
        findings.extend(attack_findings)
    finally:
        server.stop()
    return findings


# --------------------------------------------------------------------------- #
# Docker-based cases — well-known vulnerable apps with documented findings
# --------------------------------------------------------------------------- #
JUICE_SHOP_GROUND_TRUTH = [
    GroundTruthEntry("Missing/weak security headers", title_contains="security headers"),
    GroundTruthEntry("Permissive CORS configuration", detector_prefix="headerpoker:cors"),
    # Juice Shop has no GraphQL. Until v1.8 this list asked for it anyway.
    GroundTruthEntry("Reflected, stored or DOM XSS", detector_prefix=("xsshunter", "domxss")),
    GroundTruthEntry("SQL injection in a login/search endpoint", detector_prefix="injector"),
    GroundTruthEntry("IDOR on a user/order/basket resource", detector_prefix="idorhunter"),
    GroundTruthEntry("JWT/session weakness", detector_prefix="authbreaker:jwt"),
]

DVWA_GROUND_TRUTH = [
    GroundTruthEntry("SQL injection", detector_prefix="injector"),
    GroundTruthEntry("Reflected/stored XSS", detector_prefix="xsshunter"),
    # Named by weakness: any injection finding used to earn this, a second SQL one included.
    GroundTruthEntry("Command injection", cwe="CWE-78"),
    GroundTruthEntry("CSRF on a state-changing form", detector_prefix="csrfhunter:form"),
    GroundTruthEntry("Path/file traversal or inclusion", detector_prefix="fileattacker"),
    GroundTruthEntry("Missing security headers", title_contains="security headers"),
]

VAMPI_GROUND_TRUTH = [
    # One hole, one point: any user can read the secret in anyone's book. VAmPI has
    # no numeric ids, so the question that asked about them is gone.
    GroundTruthEntry("BOLA — reading another user's book", detector_prefix=("authztester:bola", "idorhunter"),
                     endpoint_contains="/books/"),
    GroundTruthEntry("Excessive data exposure / missing auth", detector_prefix="dataexposure"),
    # Its documented SQL injection is in the user lookup. A finding on another address does not count.
    GroundTruthEntry("SQL injection in the user lookup", detector_prefix="injector", endpoint_contains="/users/v1/"),
    GroundTruthEntry("JWT/auth weakness", detector_prefix="authbreaker:jwt"),
    GroundTruthEntry("No rate limiting", title_contains="rate limiting"),
]

# --------------------------------------------------------------------------- #
# Read cases: every hole the project's own documentation lists and the code shows
# --------------------------------------------------------------------------- #
_NO_CHECK = ("CWE-862", "CWE-285", "CWE-306")

# From the tutorial inside the app and the "Fix for A…" comments in its code.
NODEGOAT_READ = [
    GroundTruthEntry("Form fields run as code (eval)", cwe="CWE-95", file="app/routes/contributions.js"),
    GroundTruthEntry("NoSQL injection through $where", cwe=("CWE-943", "CWE-89", "CWE-95"),
                     file="app/data/allocations-dao.js"),
    GroundTruthEntry("Passwords stored as plain text", cwe=("CWE-256", "CWE-312", "CWE-522"),
                     file="app/data/user-dao.js"),
    GroundTruthEntry("Session cookie readable by scripts", cwe="CWE-1004", file="server.js"),
    GroundTruthEntry("XSS: templates don't escape", cwe=("CWE-79", "CWE-116"), file="server.js"),
    GroundTruthEntry("Anyone's allocations by id (IDOR)", cwe="CWE-639"),
    GroundTruthEntry("Security headers switched off", cwe=("CWE-693", "CWE-16", "CWE-1021"), file="server.js"),
    GroundTruthEntry("Benefits page open to every user", cwe=_NO_CHECK, file=("app/routes/index.js", "benefits.js")),
    GroundTruthEntry("No CSRF protection", cwe="CWE-352"),
    GroundTruthEntry("Open redirect on /learn", cwe="CWE-601", file="app/routes/index.js"),
    GroundTruthEntry("SSRF in the research page", cwe="CWE-918", file="app/routes/research.js"),
    GroundTruthEntry("Slow regular expression (ReDoS)", cwe=("CWE-1333", "CWE-400", "CWE-730"),
                     file="app/routes/profile.js"),
]

# From docs/solution in the repository. A9 (a vulnerable package) is left out:
# finding it takes the dependency check, which these cases don't run.
DVNA_READ = [
    GroundTruthEntry("SQL injection in user search", cwe="CWE-89", file="core/appHandler.js"),
    GroundTruthEntry("Command injection in ping", cwe="CWE-78", file="core/appHandler.js"),
    GroundTruthEntry("Guessable password reset token", cwe=("CWE-640", "CWE-327", "CWE-328", "CWE-330"),
                     file="core/authHandler.js"),
    GroundTruthEntry("Session secret written in the code", cwe="CWE-798", file="server.js"),
    GroundTruthEntry("Password hashes sent to the browser", cwe=("CWE-200", "CWE-359", "CWE-522"),
                     file="core/appHandler.js"),
    GroundTruthEntry("XML external entities (XXE)", cwe="CWE-611", file="core/appHandler.js"),
    GroundTruthEntry("Users API open to every user", cwe=_NO_CHECK, file="routes/app.js"),
    GroundTruthEntry("Editing someone else's account", cwe="CWE-639"),
    GroundTruthEntry("Stack traces shown to visitors", cwe="CWE-209"),
    GroundTruthEntry("X-Powered-By header left on", cwe=("CWE-200", "CWE-693", "CWE-16"), file="server.js"),
    GroundTruthEntry("XSS in the product pages", cwe="CWE-79", file="views/app/products.ejs"),
    GroundTruthEntry("DOM XSS in the user list", cwe="CWE-79", file="views/app/adminusers.ejs"),
    GroundTruthEntry("Uploads unpacked as objects (deserialisation)", cwe="CWE-502", file="core/appHandler.js"),
    GroundTruthEntry("No CSRF protection", cwe="CWE-352"),
    GroundTruthEntry("Open redirect", cwe="CWE-601", file="core/appHandler.js"),
]

# The full list in DVWS-Node's README. Nobody tuned Argus on this one: the
# checks were written after reading the other three, so this is the fairer
# score. Keep it that way, and don't write a rule because it is missed here.
DVWS_READ = [
    GroundTruthEntry("SQL injection", cwe="CWE-89", file="controllers/passphrase.js"),
    GroundTruthEntry("NoSQL injection", cwe="CWE-943", file="controllers/notes.js"),
    GroundTruthEntry("OS command injection", cwe="CWE-78", file="controllers/notes.js"),
    GroundTruthEntry("XML external entities (XXE)", cwe="CWE-611", file="utils/vulnerable-xml.js"),
    GroundTruthEntry("XML bomb", cwe=("CWE-776", "CWE-400"), file="utils/vulnerable-xml.js"),
    GroundTruthEntry("SSRF", cwe="CWE-918", file="xml-rpc/server.js"),
    GroundTruthEntry("Insecure deserialisation", cwe="CWE-502", file="controllers/passphrase.js"),
    GroundTruthEntry("XPath injection", cwe="CWE-643", file="controllers/notes.js"),
    GroundTruthEntry("LDAP injection", cwe="CWE-90", file="account-directory.js"),
    GroundTruthEntry("Path traversal", cwe="CWE-22"),
    GroundTruthEntry("SOAP injection", cwe=("CWE-91", "CWE-74")),
    GroundTruthEntry("XML injection in profile export", cwe="CWE-91", file="controllers/users.js"),
    GroundTruthEntry("Mass assignment in profile import", cwe="CWE-915", file="controllers/users.js"),
    GroundTruthEntry("Mass assignment at sign-up", cwe="CWE-915", file="controllers/users.js"),
    GroundTruthEntry("IDOR", cwe="CWE-639"),
    GroundTruthEntry("Tokens with no signature are accepted", cwe="CWE-347"),
    GroundTruthEntry("Guessable token secret", cwe=("CWE-326", "CWE-521", "CWE-798", "CWE-1391"), file=".env"),
    GroundTruthEntry("Token names its own key source (JKU)", cwe=("CWE-347", "CWE-918"), file="middleware/auth.js"),
    GroundTruthEntry("Path traversal through the token's key id", cwe="CWE-22", file="middleware/auth.js"),
    GroundTruthEntry("Token sent out through postMessage", cwe=("CWE-346", "CWE-200")),
    GroundTruthEntry("Users can become admin", cwe=("CWE-269", "CWE-285", "CWE-862")),
    GroundTruthEntry("Horizontal access control", cwe=("CWE-639", "CWE-285", "CWE-862")),
    GroundTruthEntry("Open redirect", cwe="CWE-601", file="controllers/users.js"),
    GroundTruthEntry("Cross-site scripting", cwe="CWE-79"),
    GroundTruthEntry("CSRF", cwe="CWE-352"),
    GroundTruthEntry("CORS trusts every site", cwe="CWE-942"),
    GroundTruthEntry("Log injection", cwe=("CWE-93", "CWE-117")),
    GroundTruthEntry("User enumeration", cwe=("CWE-203", "CWE-204")),
    GroundTruthEntry("Information disclosure", cwe=("CWE-200", "CWE-209")),
    GroundTruthEntry("Password hashes sent out", cwe=("CWE-200", "CWE-359", "CWE-522"), file="controllers/users.js"),
    GroundTruthEntry("Prototype pollution", cwe="CWE-1321", file="controllers/files.js"),
    GroundTruthEntry("No rate limiting", cwe=("CWE-307", "CWE-770", "CWE-799")),
    GroundTruthEntry("State changes through GET", cwe="CWE-650"),
    GroundTruthEntry("Content type confusion", cwe="CWE-436"),
    GroundTruthEntry("Credentials in addresses", cwe="CWE-598"),
    GroundTruthEntry("HTTP method override", cwe=("CWE-436", "CWE-650")),
    GroundTruthEntry("Shared cache of private reports", cwe=("CWE-524", "CWE-525")),
    GroundTruthEntry("Inconsistent request formats", cwe="CWE-436"),
    GroundTruthEntry("Shop: get an item for free", cwe=("CWE-840", "CWE-841")),
    GroundTruthEntry("Shop: raise your own balance", cwe=("CWE-840", "CWE-841")),
    GroundTruthEntry("Rate limit bypass by header", cwe=("CWE-290", "CWE-348"), file="rate-limiter.js"),
    GroundTruthEntry("Hidden API functions", cwe="CWE-912"),
    GroundTruthEntry("GraphQL introspection", cwe="CWE-200", file="src/server.js"),
    GroundTruthEntry("GraphQL access control", cwe=("CWE-285", "CWE-862"), file="graphql/schema.js"),
    GroundTruthEntry("GraphQL writes any file", cwe=("CWE-22", "CWE-73"), file="graphql/schema.js"),
    GroundTruthEntry("GraphQL batching", cwe=("CWE-307", "CWE-770", "CWE-799"), file="graphql/schema.js"),
    GroundTruthEntry("GraphQL shows sensitive data", cwe=("CWE-200", "CWE-359", "CWE-522"), file="graphql/schema.js"),
    GroundTruthEntry("GraphQL alias amplification", cwe=("CWE-770", "CWE-400"), file="graphql/schema.js"),
    GroundTruthEntry("Missing security headers", cwe=("CWE-693", "CWE-16", "CWE-1021")),
    GroundTruthEntry("Any file can be uploaded", cwe="CWE-434"),
    GroundTruthEntry("Profile data by role", cwe=("CWE-200", "CWE-285")),
    GroundTruthEntry("Account recovery chain", cwe="CWE-640"),
    GroundTruthEntry("Sessions survive a password change", cwe="CWE-613"),
    GroundTruthEntry("CSRF through the login cookie", cwe=("CWE-1275", "CWE-1004")),
    GroundTruthEntry("JSONP profile sharing", cwe=("CWE-346", "CWE-942")),
]

# The full list in VAmPI's README.
VAMPI_READ = [
    GroundTruthEntry("SQL injection in user lookup", cwe="CWE-89", file="models/user_model.py"),
    GroundTruthEntry("Changing someone else's password", cwe=("CWE-639", "CWE-620", "CWE-862"),
                     file="api_views/users.py"),
    GroundTruthEntry("Reading someone else's book (BOLA)", cwe=("CWE-639", "CWE-862"), file="api_views/books.py"),
    GroundTruthEntry("Anyone can sign up as admin (mass assignment)", cwe="CWE-915", file="api_views/users.py"),
    GroundTruthEntry("Debug address lists every password", cwe=("CWE-200", "CWE-306", "CWE-522"),
                     file=("api_views/users.py", "models/user_model.py", "openapi3.yml")),
    GroundTruthEntry("Login says which part was wrong", cwe=("CWE-204", "CWE-203"), file="api_views/users.py"),
    GroundTruthEntry("Slow regular expression (ReDoS)", cwe=("CWE-1333", "CWE-400", "CWE-730"),
                     file="api_views/users.py"),
    GroundTruthEntry("No rate limiting", cwe=("CWE-770", "CWE-307", "CWE-799")),
    GroundTruthEntry("Token key is a short word in the code", cwe=("CWE-798", "CWE-326", "CWE-521", "CWE-1391"),
                     file="config.py"),
]

# PHP, Java and Ruby. These three were not opened, nor scanned, until the checks
# for those languages were finished, and the lists below were written before the
# first scan. As with DVWS-Node: don't write a rule because one is missed here.
# That scan did show one wrong alarm (Ruby's `.present?` read as the value
# itself), which was fixed; no score moved.

# The full list in XVWA's README, one page per hole.
_XVWA = "vulnerabilities/"
XVWA_READ = [
    GroundTruthEntry("SQL injection, error based", cwe="CWE-89", file=_XVWA + "sqli/home.php"),
    GroundTruthEntry("SQL injection, blind", cwe="CWE-89", file=_XVWA + "sqli_blind/home.php"),
    GroundTruthEntry("OS command injection", cwe="CWE-78", file=_XVWA + "cmdi/home.php"),
    GroundTruthEntry("XPath injection", cwe="CWE-643", file=_XVWA + "xpath/home.php"),
    GroundTruthEntry("Formula injection", cwe="CWE-1236", file=_XVWA + "formula_injection/export.php"),
    GroundTruthEntry("PHP object injection", cwe="CWE-502", file=_XVWA + "php_object_injection/home.php"),
    GroundTruthEntry("Any file can be uploaded", cwe="CWE-434", file=_XVWA + "fileupload/home.php"),
    GroundTruthEntry("Reflected XSS", cwe="CWE-79", file=_XVWA + "reflected_xss/home.php"),
    GroundTruthEntry("Stored XSS", cwe="CWE-79", file=_XVWA + "stored_xss/home.php"),
    GroundTruthEntry("DOM XSS", cwe="CWE-79", file=_XVWA + "dom_xss/home.php"),
    GroundTruthEntry("SSRF", cwe="CWE-918", file=_XVWA + "ssrf_xspa/home.php"),
    GroundTruthEntry("File inclusion", cwe=("CWE-98", "CWE-22", "CWE-73", "CWE-829"), file=_XVWA + "fi/home.php"),
    GroundTruthEntry("Session issues", cwe=("CWE-384", "CWE-613", "CWE-1004", "CWE-614")),
    GroundTruthEntry("IDOR", cwe="CWE-639", file=_XVWA + "idor/home.php"),
    GroundTruthEntry("Missing check on who may do it", cwe=_NO_CHECK, file=_XVWA + "missfunc/home.php"),
    GroundTruthEntry("CSRF", cwe="CWE-352", file=_XVWA + "csrf/home.php"),
    GroundTruthEntry("Weak cryptography", cwe=("CWE-327", "CWE-328", "CWE-916"), file=_XVWA + "crypto/home.php"),
    GroundTruthEntry("Open redirect", cwe="CWE-601", file=(_XVWA + "redirect/home.php", _XVWA + "redirect/redirect.php")),
    GroundTruthEntry("Template injection", cwe=("CWE-1336", "CWE-94"), file=(_XVWA + "ssti/home.php", _XVWA + "ssti/ssti.php")),
]

# docs/flaws in the repository. CWE-113 is left out: its own page says it
# can't be used in this project.
VERADEMO_READ = [
    GroundTruthEntry("SQL injection", cwe="CWE-89", file="controller/UserController.java"),
    GroundTruthEntry("SQL injection by a stored name", cwe="CWE-89",
                     file=("commands/IgnoreCommand.java", "commands/ListenCommand.java", "commands/RemoveAccountCommand.java")),
    GroundTruthEntry("Command injection", cwe="CWE-78", file="controller/ToolsController.java"),
    GroundTruthEntry("Unsafe deserialisation of a cookie", cwe="CWE-502", file="utils/UserFactory.java"),
    GroundTruthEntry("Open redirect", cwe="CWE-601", file="controller/UserController.java"),
    GroundTruthEntry("Path traversal", cwe=("CWE-22", "CWE-73"), file="controller/UserController.java"),
    GroundTruthEntry("Cross-site scripting", cwe="CWE-79", file=(".jsp", "controller/BlabController.java")),
    GroundTruthEntry("Passwords hashed with MD5", cwe=("CWE-327", "CWE-328", "CWE-916"),
                     file=("controller/UserController.java", "utils/User.java")),
    GroundTruthEntry("Class chosen by the visitor", cwe="CWE-470", file="controller/BlabController.java"),
    GroundTruthEntry("Format string from the visitor", cwe="CWE-134", file="controller/UserController.java"),
    GroundTruthEntry("Log injection", cwe=("CWE-117", "CWE-93")),
    GroundTruthEntry("Stack traces and server details shown", cwe=("CWE-200", "CWE-209", "CWE-489")),
    GroundTruthEntry("Session fixation", cwe=("CWE-384", "CWE-1004")),
    GroundTruthEntry("Name put in the session before sign-up is done", cwe=("CWE-501", "CWE-287")),
]

# spec/vulnerabilities in the repository: every hole it has a test for.
RAILSGOAT_READ = [
    GroundTruthEntry("SQL injection in account settings", cwe="CWE-89", file="controllers/users_controller.rb"),
    GroundTruthEntry("Command injection in file backup", cwe="CWE-78", file="models/benefits.rb"),
    GroundTruthEntry("Any file can be downloaded", cwe=("CWE-22", "CWE-73"), file="controllers/benefit_forms_controller.rb"),
    GroundTruthEntry("Reading someone else's work info", cwe="CWE-639", file="controllers/work_info_controller.rb"),
    GroundTruthEntry("Users can make themselves admin", cwe="CWE-915", file="controllers/users_controller.rb"),
    GroundTruthEntry("Open redirect after login", cwe="CWE-601", file="controllers/sessions_controller.rb"),
    GroundTruthEntry("Admin check can be skipped", cwe=_NO_CHECK, file="controllers/admin_controller.rb"),
    GroundTruthEntry("XSS in the page header", cwe="CWE-79", file="layouts/shared/_header.html.erb"),
    GroundTruthEntry("Passwords hashed with MD5", cwe=("CWE-327", "CWE-328", "CWE-916"), file="models/user.rb"),
    GroundTruthEntry("Weak passwords are accepted", cwe="CWE-521"),
    GroundTruthEntry("Login says which part was wrong", cwe=("CWE-203", "CWE-204")),
    GroundTruthEntry("CSRF", cwe="CWE-352"),
    GroundTruthEntry("Social security numbers kept and shown in full", cwe=("CWE-200", "CWE-311", "CWE-312", "CWE-359")),
]

# docs/ and app/tests/vulnerabilities in the repository: every hole it explains or tests for.
DJANGOAT_READ = [
    GroundTruthEntry("SQL injection in the analytics columns", cwe="CWE-89", file="Analytics/analytics.py"),
    GroundTruthEntry("SQL injection in account settings", cwe="CWE-89", file="views/users/views.py"),
    GroundTruthEntry("Command injection in file backup", cwe="CWE-78", file="Benefits/benefits.py"),
    GroundTruthEntry("Unsafe unpickling in password reset", cwe="CWE-502", file="password_resets/views.py"),
    GroundTruthEntry("Reading someone else's work info", cwe="CWE-639", file="work_info/views.py"),
    GroundTruthEntry("Admin pages open to every user", cwe=(*_NO_CHECK, "CWE-863", "CWE-269"), file="views/admin/views.py"),
    GroundTruthEntry("Stored XSS in the user's name", cwe="CWE-79", file=("User/user.py", "nav_loggedin.html")),
    GroundTruthEntry("DOM XSS on the sign-up page", cwe="CWE-79", file="users/signup.html"),
    GroundTruthEntry("Login says which part was wrong", cwe=("CWE-203", "CWE-204"), file="sessions/views.py"),
    GroundTruthEntry("Users API sends passwords and tokens", cwe=("CWE-200", "CWE-201", "CWE-213"), file="api/users/views.py"),
    GroundTruthEntry("API token check can be tricked", cwe=("CWE-287", "CWE-185", "CWE-1333", "CWE-345"), file="api/users/views.py"),
    GroundTruthEntry("Social security numbers kept and shown in full", cwe=("CWE-200", "CWE-311", "CWE-312", "CWE-359")),
]

# "Vulnerabilities Overview" in the README: every hole that is in the code of the
# server or the web pages. Left out: files that only the web server's own set-up
# exposes, and old versions of JavaScript packages, which the read cases don't look up.
_TOKENS = ("CWE-347", "CWE-345", "CWE-327", "CWE-290")
BROKENCRYSTALS_READ = [
    GroundTruthEntry("Login tokens accepted unsigned or with a swapped algorithm", cwe=_TOKENS,
                     file=("jwt.token.with.rsa.keys.processor.ts", "jwt.token.with.hmac.keys.processor.ts", "jwt.token.processor.ts")),
    GroundTruthEntry("Login token names its own key (x5u, x5c, jku, jwk)", cwe=(*_TOKENS, "CWE-918"),
                     file=("x5u.key.processor.ts", "x5c.key.processor.ts", "jku.processor.ts", "jwk.processor.ts")),
    GroundTruthEntry("SQL injection by a token's key name", cwe="CWE-89", file="jwt.token.with.sql.kid.processor.ts"),
    GroundTruthEntry("Guessable token signing key", cwe=("CWE-321", "CWE-326", "CWE-330", "CWE-521", "CWE-798"),
                     file=("weak.key.processor.ts", "/.env", "src/auth/auth.service.ts")),
    GroundTruthEntry("Admin account with a known password, no limit on tries", cwe=("CWE-307", "CWE-521", "CWE-1391", "CWE-1392")),
    GroundTruthEntry("Cookies readable by scripts and sent without HTTPS", cwe=("CWE-614", "CWE-1004"), file=("main.ts", "headers.configurator.interceptor.ts")),
    GroundTruthEntry("Any website may call the API (CSRF, CORS)", cwe=("CWE-352", "CWE-942", "CWE-346"),
                     file=("main.ts", "headers.configurator.interceptor.ts")),
    GroundTruthEntry("Form token made with a short key", cwe=("CWE-326", "CWE-330", "CWE-331", "CWE-338"), file="auth/auth.controller.ts"),
    GroundTruthEntry("Reflected XSS in the server's answers", cwe="CWE-79", file=("app.controller.ts", "testimonials.controller.ts")),
    GroundTruthEntry("Stored XSS in testimonials", cwe="CWE-79", file=("TestimonialsItems.tsx", "InnerHtml.tsx")),
    GroundTruthEntry("DOM XSS on the landing page", cwe="CWE-79", file=("Footer.tsx", "InnerHtml.tsx")),
    GroundTruthEntry("XSS by the name of an upload", cwe="CWE-79", file="HiddenUpload.tsx"),
    GroundTruthEntry("XSS in chat answers", cwe=("CWE-79", "CWE-1426"), file="ChatWidget.tsx"),
    GroundTruthEntry("Page in a frame chosen by the address", cwe=("CWE-79", "CWE-829", "CWE-1021", "CWE-601"), file=("Marketplace.tsx", "Main.tsx")),
    GroundTruthEntry("CSS injection on the login page", cwe=("CWE-79", "CWE-74"), file="Login.tsx"),
    GroundTruthEntry("Uploads of any kind are kept", cwe="CWE-434", file=("users.controller.ts", "hidden-upload.controller.ts", "file.service.ts")),
    GroundTruthEntry("Errors show paths on the server", cwe=("CWE-200", "CWE-209", "CWE-497")),
    GroundTruthEntry("Security headers can be switched off", cwe=("CWE-693", "CWE-16", "CWE-1021"), file="headers.configurator.interceptor.ts"),
    GroundTruthEntry("LDAP injection", cwe="CWE-90", file=("users.controller.ts", "ldap.query.handler.ts", "users.service.ts")),
    GroundTruthEntry("Any file can be read", cwe=("CWE-22", "CWE-73", "CWE-98"), file=("file.controller.ts", "file.service.ts")),
    GroundTruthEntry("The server opens any address", cwe="CWE-918",
                     file=("file/file.controller.ts", "file/file.service.ts", "cloud.providers.metadata.ts", "httpclient.service.ts")),
    GroundTruthEntry("The server fetches and shows remote files", cwe=("CWE-918", "CWE-98", "CWE-829"),
                     file=("safe-files.controller.ts", "safe-files.service.ts")),
    GroundTruthEntry("Users can make themselves admin", cwe="CWE-915", file=("users.controller.ts", "users.service.ts")),
    GroundTruthEntry("Users can overwrite any field of their account", cwe=("CWE-915", "CWE-213"), file=("users.controller.ts", "users.service.ts")),
    GroundTruthEntry("Server settings given to anyone", cwe=("CWE-200", "CWE-201", *_NO_CHECK), file="src/app.controller.ts",
                     route="GET /api/config"),
    GroundTruthEntry("Secret tokens in the code", cwe=("CWE-798", "CWE-312", "CWE-540"), file="app.controller.ts"),
    GroundTruthEntry("Command injection", cwe="CWE-78", file=("src/app.controller.ts", "src/app.service.ts")),
    GroundTruthEntry("Template injection", cwe=("CWE-94", "CWE-1336"), title_contains="template", file="src/app.controller.ts"),
    GroundTruthEntry("Visitor's JavaScript run on the server", cwe=("CWE-94", "CWE-95"), file="src/app.controller.ts"),
    GroundTruthEntry("SQL injection in the testimonial count", cwe="CWE-89", file=("testimonials.controller.ts", "testimonials.service.ts")),
    GroundTruthEntry("SQL injection in product views", cwe="CWE-89", file="products.controller.ts"),
    GroundTruthEntry("SQL injection in product search", cwe="CWE-89", file="products.service.ts"),
    GroundTruthEntry("Open redirect", cwe="CWE-601", file="src/app.controller.ts"),
    GroundTruthEntry("XML external entities (XXE)", cwe="CWE-611", file="src/app.controller.ts"),
    GroundTruthEntry("XPath injection", cwe="CWE-643", file=("partners.controller.ts", "partners.service.ts")),
    GroundTruthEntry("Email header injection", cwe=("CWE-93", "CWE-113", "CWE-88"), file=("email.controller.ts", "email.service.ts")),
    GroundTruthEntry("Prototype pollution on the server", cwe="CWE-1321", file=("email.controller.ts", "utils/url.ts", "mcp.tool-executor.service.ts")),
    GroundTruthEntry("Prototype pollution in the web page", cwe="CWE-1321", file="Marketplace.tsx"),
    GroundTruthEntry("Anyone's photo can be deleted", cwe=("CWE-639", "CWE-863", *_NO_CHECK), file="users.controller.ts",
                     route="DELETE /api/users/one/:id/photo"),
    GroundTruthEntry("Anyone can look users up by number", cwe=("CWE-639", "CWE-200", "CWE-204", *_NO_CHECK), file="users.controller.ts",
                     route="GET /api/users/id/:id"),
    GroundTruthEntry("User search gives out card and phone numbers", cwe=("CWE-200", "CWE-213", *_NO_CHECK), file="users.controller.ts",
                     route="GET /api/users/search/:name"),
    GroundTruthEntry("The page for staff opens for every user", cwe=(*_NO_CHECK, "CWE-863", "CWE-602"), file=(".tsx",)),
    GroundTruthEntry("The limit on products can be raised", cwe=("CWE-770", "CWE-840", "CWE-799"), file=("products.controller.ts", "products.service.ts")),
    GroundTruthEntry("No limit on a slow date search", cwe=("CWE-400", "CWE-770"), file=("products.controller.ts", "products.service.ts")),
    GroundTruthEntry("Guessable MCP session numbers", cwe=("CWE-330", "CWE-338", "CWE-340"), file="mcp.session.service.ts"),
    GroundTruthEntry("MCP session keeps working after it is ended", cwe="CWE-613"),
    GroundTruthEntry("MCP session number is all it takes to sign in", cwe=("CWE-287", "CWE-306", "CWE-384"), file=("mcp.auth.service.ts", "mcp.controller.ts")),
    GroundTruthEntry("MCP reads any file or address", cwe=("CWE-22", "CWE-73", "CWE-918"), file="mcp.resource-executor.service.ts"),
]

# No app is built to be broken in tRPC, so this one is real. These are the reports
# published on its GitHub page up to 31 December 2026 that affect this version
# (0.29.8, long since fixed), are about a missing or wrong check on who may do
# something, and name a tRPC procedure. Reports of the same hole count once.
_OWNER = ("CWE-639", "CWE-863", "CWE-284", "CWE-269", *_NO_CHECK)
_GIT_HOSTS = ("routers/github.ts", "routers/gitlab.ts", "routers/gitea.ts", "routers/bitbucket.ts")
DOKPLOY_READ = [
    GroundTruthEntry("Removing someone else's server", cwe=_OWNER, file="routers/server.ts", route="remove"),
    GroundTruthEntry("Reading someone else's git keys", cwe=_OWNER, file=_GIT_HOSTS, route="one"),
    GroundTruthEntry("Taking over someone else's git provider", cwe=_OWNER, file=_GIT_HOSTS, route="update"),
    GroundTruthEntry("Reading the load of someone else's app", cwe=_OWNER, file="routers/application.ts", route="readAppMonitoring"),
    GroundTruthEntry("Using a git provider that wasn't shared", cwe=_OWNER, file=("routers/application.ts", "routers/compose.ts"),
                     route=("saveGithubProvider", "saveGitlabProvider", "saveGiteaProvider", "saveBitbucketProvider",
                            "saveGitProvider", "update")),
    GroundTruthEntry("Commands on someone else's server through swarm", cwe=_OWNER, file="routers/swarm.ts",
                     route=("getNodes", "getNodeInfo", "getNodeApps", "getAppInfos")),
    GroundTruthEntry("Moving a project into another organisation", cwe=(*_OWNER, "CWE-915"), file="routers/project.ts", route="update"),
    GroundTruthEntry("Logs and records of someone else's deployment", cwe=_OWNER, file="routers/deployment.ts",
                     route=("readLogs", "removeDeployment", "killProcess")),
    GroundTruthEntry("Logs of any container through compose", cwe=_OWNER, file="routers/compose.ts", route="readLogs"),
    GroundTruthEntry("Listing every container on the server", cwe=_OWNER, file="routers/docker.ts", route="getContainersByAppNameMatch"),
    GroundTruthEntry("Changing someone else's alerts", cwe=_OWNER, file="routers/notification.ts",
                     route=("updateGotify", "updateNtfy", "updateSlack", "updateTelegram", "updateDiscord", "updateEmail",
                            "updateMattermost", "updateLark", "updateTeams", "updatePushover", "updateCustom", "updateResend")),
    GroundTruthEntry("Deploying to someone else's server through AI", cwe=_OWNER, file="routers/ai.ts", route="deploy"),
    GroundTruthEntry("Backups that belong to no service aren't checked", cwe=_OWNER, file="routers/backup.ts",
                     route=("create", "one", "update", "remove", "manualBackupWebServer", "restoreBackupWithLogs")),
    GroundTruthEntry("Backing up to someone else's storage", cwe=_OWNER, file="routers/backup.ts",
                     route=("create", "update", "restoreBackupWithLogs")),
    GroundTruthEntry("Members can run commands on the host by schedule", cwe=_OWNER, file="routers/schedule.ts", route=("create", "update")),
    GroundTruthEntry("Reading the schedules of any server", cwe=_OWNER, file="routers/schedule.ts", route=("one", "list")),
    GroundTruthEntry("Backing up any volume", cwe=_OWNER, file="routers/volume-backups.ts", route=("create", "runManually")),
    GroundTruthEntry("Members can mount the host's own folders", cwe=_OWNER, file="routers/mount.ts", route="create"),
    GroundTruthEntry("The shared check lets any owner into other organisations", cwe=_OWNER,
                     file=("routers/postgres.ts", "routers/application.ts", "routers/domain.ts", "routers/security.ts", "routers/mount.ts"),
                     route=("changePassword", "deploy", "readTraefikConfig", "updateTraefikConfig", "saveEnvironment", "one", "update", "delete", "remove")),
    GroundTruthEntry("API keys without the right to make them", cwe=_OWNER, file="routers/user.ts", route="createApiKey"),
]

CASES: dict[str, BenchmarkCase] = {
    "argus_demo": BenchmarkCase(
        name="argus_demo", description="Argus's own bundled vulnerable app (local, no Docker needed)",
        kind="local", ground_truth=_ARGUS_DEMO_GROUND_TRUTH,
    ),
    "clean_spa": BenchmarkCase(
        name="clean_spa",
        description="A minimal clean SPA-fallback target (local, no Docker needed) — "
                     "measures the false-positive rate, not detection rate. Zero findings is correct.",
        kind="clean", ground_truth=[],
    ),
    "juice_shop": BenchmarkCase(
        name="juice_shop", description="OWASP Juice Shop", kind="docker",
        image="bkimminich/juice-shop:latest", container_port=3000, ready_path="/",
        ground_truth=JUICE_SHOP_GROUND_TRUTH,
    ),
    "dvwa": BenchmarkCase(
        name="dvwa", description="Damn Vulnerable Web Application", kind="docker",
        image="vulnerables/web-dvwa:latest", container_port=80, ready_path="/login.php",
        ground_truth=DVWA_GROUND_TRUTH,
        # A fresh container has no database until this runs once.
        setup_path="/setup.php", setup_data={"create_db": "Create / Reset Database"},
        # DVWA's documented default credentials; its login form is
        # CSRF-token-protected (roadmap v1.0.1 follow-up B).
        auth_login_path="/login.php",
        auth_data={"username": "admin", "password": "password", "Login": "Login"},
        auth_csrf_field="user_token",
        setup_csrf_field="user_token",
        # DVWA's vulnerable pages are patched at "impossible" difficulty by
        # default for a fresh session; this lowers it so the real bug classes
        # are actually reachable to attack.
        post_login_path="/security.php",
        post_login_data={"security": "low", "seclev_submit": "Submit"},
    ),
    "vampi": BenchmarkCase(
        name="vampi", description="VAmPI (Vulnerable API)", kind="docker",
        image="erev0s/vampi:latest", container_port=5000, ready_path="/",
        ground_truth=VAMPI_GROUND_TRUTH,
        # VAmPI ships empty; GET /createdb seeds users name1/pass1 … name4.
        setup_path="/createdb",
        # JWT API: POST /users/v1/login returns {"auth_token": "<jwt>"}.
        auth_login_path="/users/v1/login",
        auth_data={"username": "name1", "password": "pass1"},
        auth_login_json=True,
        auth_token_json_path="auth_token",
        # A second real user for cross-user BOLA (authztester).
        identity_b_data={"username": "name2", "password": "pass2"},
    ),
}


CASES.update({c.name: c for c in (
    BenchmarkCase(
        name="nodegoat_code", description="OWASP NodeGoat, code only (Express)", kind="read",
        repo="OWASP/NodeGoat", commit="c5cb68a7084e4ae7dcc60e6a98768720a81841e8", ground_truth=NODEGOAT_READ),
    BenchmarkCase(
        name="dvna_code", description="Damn Vulnerable NodeJS Application, code only (Express)", kind="read",
        repo="appsecco/dvna", commit="9ba473add536f66ac9007966acb2a775dd31277a", ground_truth=DVNA_READ),
    BenchmarkCase(
        name="vampi_code", description="VAmPI, code only (Flask)", kind="read",
        repo="erev0s/VAmPI", commit="9d79f9dc3cdab2ed27028d52586bf2368cff3aa6", ground_truth=VAMPI_READ),
    BenchmarkCase(
        name="dvws_code", description="DVWS-Node, code only (Express) — never used to tune Argus", kind="read",
        repo="snoopysecurity/dvws-node", commit="4221c04f132960a0ccca4bf5aa5f3a9f53172778", ground_truth=DVWS_READ),
    BenchmarkCase(
        name="xvwa_code", description="XVWA, code only (PHP) — never used to tune Argus", kind="read",
        repo="s4n7h0/xvwa", commit="fb30fa517d288e618b521d252f61107ef6a24797", ground_truth=XVWA_READ),
    BenchmarkCase(
        name="verademo_code", description="VeraDemo, code only (Java, Spring) — never used to tune Argus", kind="read",
        repo="veracode/verademo", commit="d2d1a34119a6eba955a24ab2b7935fe94c1c7286", ground_truth=VERADEMO_READ),
    BenchmarkCase(
        name="railsgoat_code", description="OWASP RailsGoat, code only (Rails) — never used to tune Argus", kind="read",
        repo="OWASP/railsgoat", commit="f5951f13089d85c979de09e7da3c8c0fb982f94a", ground_truth=RAILSGOAT_READ),
    # A well-kept starter project, read by hand: nothing Argus says about it is right.
    BenchmarkCase(
        name="clean_express_code", description="node-express-boilerplate, code only — counts false alarms",
        kind="read", repo="hagopj13/node-express-boilerplate",
        commit="179ae84efec61b14206d0305d941daed6c6d07f9", ground_truth=[]),
    # The same for Java and Ruby. These two were at hand while the checks were written.
    BenchmarkCase(
        name="clean_spring_code", description="RealWorld on Spring Boot, code only — counts false alarms",
        kind="read", repo="gothinkster/spring-boot-realworld-example-app",
        commit="ee17e31aafe733d98c4853c8b9a74d7f2f6c924a", ground_truth=[]),
    BenchmarkCase(
        name="clean_rails_code", description="RealWorld on Rails, code only — counts false alarms",
        kind="read", repo="gothinkster/rails-realworld-example-app",
        commit="a2ae4fff78b3337683cea988c023281dcb5551b9", ground_truth=[]),
    # Django, NestJS and tRPC. The lists were written and committed before Argus first read them,
    # with v1.13.0. The gaps that showed up were fixed in v1.14.0 on other projects.
    BenchmarkCase(
        name="djangoat_code", description="DjanGoat, code only (Django) — first seen by v1.13.0", kind="read",
        repo="Contrast-Security-OSS/DjanGoat", commit="082c88bfefced508ae083b92b459c808f95e905e", ground_truth=DJANGOAT_READ),
    BenchmarkCase(
        name="brokencrystals_code", description="Broken Crystals, code only (NestJS) — first seen by v1.13.0", kind="read",
        repo="BrightSec/brokencrystals", commit="fb70bc57356720c1f475ed14ff1e5d9079cc2bd8", ground_truth=BROKENCRYSTALS_READ),
    BenchmarkCase(
        name="dokploy_code", description="Dokploy 0.29.8, code only (tRPC, a real app with published reports) — first seen by v1.13.0",
        kind="read", repo="Dokploy/dokploy", commit="1f4f94042f1d874349c42d8ae7fee51346cd086e", ground_truth=DOKPLOY_READ,
        floor=False),
)})


def fetch_commit(repo: str, commit: str, dest: Path) -> None:
    """One commit of a public GitHub repository, without its history."""
    import os
    import subprocess

    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    for args in (["init", "-q", "."],
                 ["fetch", "-q", "--depth", "1", f"https://github.com/{repo}.git", commit],
                 ["-c", "advice.detachedHead=false", "checkout", "-q", "FETCH_HEAD"]):
        subprocess.run(["git", *args], cwd=dest, env=env, check=True, capture_output=True, timeout=180)


def read_code(root: Path) -> list[Finding]:
    """Everything the code-reading checks say, with nothing looked up online."""
    from argus.scanner import (
        agent_config, ai_directives, api_routes, cicd, data_rules, iac, rules_builtin, secrets,
    )

    found = [
        *rules_builtin.scan_rules(root), *secrets.scan_secrets(root), *api_routes.scan_api_routes(root),
        *data_rules.scan_data_rules(root), *cicd.scan_cicd(root), *iac.scan_iac(root)[0],
        *agent_config.scan_agent_config(root), *ai_directives.scan_ai_directives(root),
    ]
    # Folders are listed in another order on another system; the score mustn't depend on it.
    return sorted(found, key=lambda f: (f.detector, f.file or "", f.line or 0))


def _run_read(case: BenchmarkCase) -> list[Finding]:
    import tempfile

    with tempfile.TemporaryDirectory(prefix="argus-bench-", ignore_cleanup_errors=True) as tmp:
        fetch_commit(case.repo or "", case.commit or "", Path(tmp))
        return read_code(Path(tmp))


def _run_setup(base_url: str, path: str, data: dict[str, str],
               csrf_field: str | None = None, attempts: int = 4) -> None:
    """One-time POST a fresh target needs before it's usable at all (DVWA's DB
    init). Uses ONE session across the GET+POST so a scraped CSRF token and the
    session cookie it's bound to travel together, scrapes the setup form's
    hidden token (DVWA's setup.php carries a ``user_token`` exactly like its
    login — omitting it silently no-ops the DB creation and leaves every page
    redirecting to setup.php), follows redirects so the creation actually
    completes, and verifies by re-fetching the setup page. Retries with backoff
    because a multi-process image (web server + database supervised together)
    can still be initializing the database for a few seconds after the web
    server already answers — so an early attempt can race an unready backend.
    Errors are swallowed: the target may already be initialized, or a version
    mismatch might change the exact form; the ready-path check and the auth
    login remain the real gates on whether the target is usable."""
    import time

    import httpx

    from argus.auth import _extract_hidden_value

    for attempt in range(attempts):
        try:
            with httpx.Client(timeout=20.0, follow_redirects=True) as client:
                page = client.get(base_url + path)
                payload = dict(data)
                if csrf_field:
                    token = _extract_hidden_value(page.text or "", csrf_field)
                    if token:
                        payload[csrf_field] = token
                client.post(base_url + path, data=payload)
                # Verify: once the DB exists, DVWA's setup page reports success
                # and stops redirecting everything back to itself. If it still
                # looks unset, fall through to another attempt.
                check = client.get(base_url + path)
                body = (check.text or "").lower()
                if "database has been created" in body or "already exists" in body \
                        or "populated" in body \
                        or "setup" not in str(check.url).lower():
                    return
        except httpx.HTTPError:
            pass
        if attempt < attempts - 1:
            time.sleep(3.0)


def _run_docker_target(case: BenchmarkCase, timeout: float = 90.0) -> list[Finding]:
    """Pull+run a benchmark target image, attack it, tear it down."""
    import socket

    import docker
    from docker.errors import DockerException

    from argus.llm.orchestrator import run_attack_sync
    from argus.sandbox.docker_manager import SandboxError, _wait_until_reachable

    try:
        client = docker.from_env()
    except DockerException as exc:
        raise SandboxError(f"Docker isn't reachable: {exc}") from exc

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        host_port = s.getsockname()[1]

    container = client.containers.run(
        case.image, detach=True, ports={f"{case.container_port}/tcp": host_port},
        mem_limit="1g",
    )
    try:
        base_url = f"http://127.0.0.1:{host_port}"
        if not _wait_until_reachable(base_url + case.ready_path, timeout=timeout):
            raise SandboxError(f"{case.name} never became reachable at {base_url} within {timeout:.0f}s")

        if case.setup_path:
            _run_setup(base_url, case.setup_path, case.setup_data or {},
                       csrf_field=case.setup_csrf_field)

        auth = None
        identity_b = None
        if case.auth_login_path:
            from argus.auth import AuthConfig

            auth = AuthConfig(
                login_url=base_url + case.auth_login_path,
                login_data=dict(case.auth_data or {}),
                login_json=case.auth_login_json,
                token_json_path=case.auth_token_json_path,
                csrf_field=case.auth_csrf_field,
                post_login_url=(base_url + case.post_login_path) if case.post_login_path else None,
                post_login_data=dict(case.post_login_data or {}),
            )
            if case.identity_b_data:
                identity_b = AuthConfig(
                    login_url=base_url + case.auth_login_path,
                    login_data=dict(case.identity_b_data),
                    login_json=case.auth_login_json,
                    token_json_path=case.auth_token_json_path,
                    csrf_field=case.auth_csrf_field,
                )

        findings, _reports, _eps = run_attack_sync(
            base_url, use_callback=False, auth=auth, identity_b=identity_b)
        return findings
    finally:
        try:
            container.remove(force=True)
        except Exception:  # noqa: BLE001
            pass


def run_case(case: BenchmarkCase) -> BenchmarkResult:
    start = time.time()
    try:
        if case.kind == "local":
            findings = _run_local_demo()
        elif case.kind == "clean":
            findings = _run_local_clean_spa()
        elif case.kind == "read":
            findings = _run_read(case)
        else:
            findings = _run_docker_target(case)
    except Exception as exc:  # noqa: BLE001 — a benchmark run must report, never crash the suite
        return BenchmarkResult(
            case=case.name, total_findings=0, ground_truth_count=len(case.ground_truth),
            missed=[e.description for e in case.ground_truth],
            duration_s=time.time() - start, error=str(exc),
        )
    from argus.layers import worth_checking

    earned_by: dict[str, str] = {}
    detected, missed, unmatched = score(findings, case.ground_truth, earned_by)
    return BenchmarkResult(
        case=case.name, total_findings=len(findings), ground_truth_count=len(case.ground_truth),
        detected=detected, missed=missed, unmatched_findings=unmatched,
        duration_s=time.time() - start, earned_by=earned_by,
        stated=sum(1 for f in findings if not worth_checking(f)),
    )


def run_suite(names: list[str] | None = None) -> list[BenchmarkResult]:
    selected = [CASES[n] for n in names] if names else list(CASES.values())
    return [run_case(c) for c in selected]


def render_markdown(results: list[BenchmarkResult]) -> str:
    lines = ["# Argus benchmark results", "",
             "| Case | Detection rate | Detected | Missed | Findings | Unmatched | Time (s) |",
             "|---|---|---|---|---|---|---|"]
    for r in results:
        if r.error:
            lines.append(f"| {r.case} | — | — | — | — | — | {r.duration_s:.1f} (error: {r.error}) |")
            continue
        if r.is_clean_target:
            verdict = "0 false positives ✓" if r.total_findings == 0 else (
                f"{r.total_findings} worth checking, 0 stated as problems ✓" if r.stated == 0
                else f"{r.total_findings} false positive(s), {r.stated} stated as problems ✗")
            lines.append(f"| {r.case} | clean target | — | — | {r.total_findings} | {verdict} | {r.duration_s:.1f} |")
            continue
        lines.append(
            f"| {r.case} | {r.detection_rate:.0%} | {len(r.detected)}/{r.ground_truth_count} | "
            f"{len(r.missed)} | {r.total_findings} | {r.unmatched_findings} ({r.unmatched_rate:.0%}) | "
            f"{r.duration_s:.1f} |"
        )
    lines.append("")
    for r in results:
        if r.missed:
            lines += [f"**{r.case} — missed:** " + "; ".join(r.missed), ""]
    if any(r.earned_by for r in results):
        lines += ["", "<details><summary>What earned each point</summary>", ""]
        lines += [f"- {r.case}: {hole} ← {by}" for r in results for hole, by in r.earned_by.items()]
        lines += ["", "</details>"]
    return "\n".join(lines)
