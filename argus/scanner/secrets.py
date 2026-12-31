"""Secret detection: known key formats, Shannon entropy, and git-history scan.

Three complementary passes:
  1. Regex match against well-known credential formats (AWS, Stripe, GitHub, …).
  2. High-entropy string detection (catches unknown key formats > 20 chars).
  3. Git-history scan — secrets removed in later commits still live in history.
All deterministic; runs with zero LLM cost.
"""

from __future__ import annotations

import base64
import json
import math
import re
import time
from pathlib import Path

from argus.config.defaults import IGNORE_DIRS
from argus.models import Finding, Severity

# --- known credential formats: (label, severity, compiled regex) ---
_SECRET_PATTERNS: list[tuple[str, Severity, re.Pattern]] = [
    ("AWS Access Key ID", Severity.CRITICAL, re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("AWS Secret Access Key", Severity.CRITICAL, re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})")),
    ("Stripe Live Secret Key", Severity.CRITICAL, re.compile(r"\bsk_live_[0-9a-zA-Z]{24,}\b")),
    ("Stripe Restricted Key", Severity.HIGH, re.compile(r"\brk_live_[0-9a-zA-Z]{24,}\b")),
    ("GitHub Token", Severity.CRITICAL, re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36,}\b")),
    ("GitHub Fine-grained PAT", Severity.CRITICAL, re.compile(r"\bgithub_pat_[0-9A-Za-z_]{80,}\b")),
    ("GitLab PAT", Severity.HIGH, re.compile(r"\bglpat-[0-9A-Za-z_\-]{20,}\b")),
    ("Slack Token", Severity.HIGH, re.compile(r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b")),
    ("Google API Key", Severity.HIGH, re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Google OAuth Client Secret", Severity.HIGH, re.compile(r"\bGOCSPX-[0-9A-Za-z_\-]{28}\b")),
    ("npm Access Token", Severity.HIGH, re.compile(r"\bnpm_[0-9A-Za-z]{36}\b")),
    ("PyPI Upload Token", Severity.HIGH, re.compile(r"\bpypi-AgE[0-9A-Za-z_\-]{50,}\b")),
    ("HashiCorp Vault Token", Severity.CRITICAL, re.compile(r"\bhvs\.[0-9A-Za-z_\-]{24,}\b")),
    ("DigitalOcean PAT", Severity.HIGH, re.compile(r"\bdop_v1_[0-9a-f]{64}\b")),
    ("Databricks Token", Severity.HIGH, re.compile(r"\bdapi[0-9a-f]{32}\b")),
    ("Shopify Access Token", Severity.HIGH, re.compile(r"\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b")),
    ("Telegram Bot Token", Severity.HIGH, re.compile(r"\b[0-9]{8,10}:AA[0-9A-Za-z_\-]{33}\b")),
    ("Square Access Token", Severity.HIGH, re.compile(r"\bsq0atp-[0-9A-Za-z_\-]{22}\b")),
    ("Twilio Account SID", Severity.HIGH, re.compile(r"\bAC[0-9a-fA-F]{32}\b")),
    ("SendGrid API Key", Severity.HIGH, re.compile(r"\bSG\.[0-9A-Za-z_\-]{22}\.[0-9A-Za-z_\-]{43}\b")),
    ("OpenAI API Key", Severity.CRITICAL, re.compile(r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b")),
    # Current OpenAI formats: project, service-account and admin keys. Each
    # embeds "T3BlbkFJ" (base64 for "OpenAI"), which keeps this from matching
    # other sk- prefixed tokens.
    ("OpenAI API Key", Severity.CRITICAL,
     re.compile(r"\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,}T3BlbkFJ[A-Za-z0-9_\-]{20,}")),
    ("Anthropic API Key", Severity.CRITICAL, re.compile(r"\bsk-ant-[0-9A-Za-z_\-]{20,}\b")),
    ("Supabase service key", Severity.CRITICAL, re.compile(r"\bsb_secret_[0-9A-Za-z_\-]{20,}")),
    ("Private Key Block", Severity.CRITICAL, re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JWT", Severity.MEDIUM, re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("DB Connection String w/ creds", Severity.HIGH, re.compile(r"(?i)(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|amqp)://([^\s:@/]+):([^\s:@/]+)@")),
    ("Generic Secret Assignment", Severity.MEDIUM, re.compile(r"(?i)[\w-]*(?:password|passwd|secret|api[_-]?key|token|access[_-]?key)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]")),
]

# Extensions worth scanning for secrets (skip binaries / images).
_TEXT_EXT = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rb", ".php", ".java", ".kt",
    ".rs", ".c", ".cpp", ".cs", ".sh", ".sql", ".vue", ".svelte", ".env",
    ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".txt", ".md",
    ".xml", ".properties", ".tf", ".tfvars",
}
_ALWAYS_SCAN = {".env", "dockerfile", "docker-compose.yml", "docker-compose.yaml"}
MAX_FILE_BYTES = 1_500_000

# Tokens that indicate a placeholder rather than a real secret.
_PLACEHOLDER = re.compile(r"(?i)(your[_-]?|example|placeholder|changeme|xxx+|<.*>|\bdummy\b|\bsample\b|\.\.\.|"
                          # Supabase's config.toml names a variable: key = "env(NAME)"
                          r"[\"']env\(\w+\)[\"'])")

# A very common README/.env.example convention: the credential's VALUE is
# literally the field's own name in caps — postgresql://USER:PASSWORD@HOST — no
# <angle brackets>, no "your_"/"example" prefix, so _PLACEHOLDER alone misses
# it. Checked against the exact matched username/password/host, never against
# the whole line, so a real secret that merely contains one of these words as
# a substring (e.g. an API key starting "user_") is never suppressed by this.
_PLACEHOLDER_FIELD_NAMES = {
    "user", "username", "uname", "pass", "passwd", "password", "pwd",
    "host", "hostname", "port", "dbname", "database", "db_name", "name",
    "key", "secret", "token", "value", "string", "credential", "credentials",
}


# The value is filled in later: ${DB_PASS}, $TOKEN, {password}, [password], %PASS%
_VARIABLE = re.compile(r"^(?:\$?\{.*\}|\$\(?\w+\)?|\[[^\]]*\]|%\w+%)$")


def _looks_like_placeholder_pair(user: str, password: str) -> bool:
    """Whether a DB connection string's username:password pair is a template,
    not a real credential.

    An explicit, unambiguous placeholder marker (your_/example/changeme/xxx/
    <...>/dummy/sample/...) on EITHER side is strong enough evidence on its
    own — no real secret coincidentally contains the substring "changeme".
    But a bare field-name-shaped value (user, host, token, key, ...) is a much
    weaker signal by itself: a real, if poorly chosen, credential can
    literally be the word "token" or "admin". Requiring that weaker signal on
    BOTH sides (not just one, which the original fix used) avoids a real bug
    found via review: `mongodb://token:8f3Kd9QpL2xVbN7mRt5Wc@host/db` has a
    genuinely random, real-looking password — suppressing the whole finding
    just because the *username* happens to be the word "token" would hide an
    actual live secret, not skip a template.
    """
    if _PLACEHOLDER.search(user) or _PLACEHOLDER.search(password) or _VARIABLE.match(password):
        return True
    return _bare_field_name(user) in _PLACEHOLDER_FIELD_NAMES and _bare_field_name(password) in _PLACEHOLDER_FIELD_NAMES


_COMMON_PLACEHOLDER_PREFIXES = ("db_", "database_", "app_", "my_")


def _bare_field_name(value: str) -> str:
    """Strip common templating wrappers (${VAR}, {{var}}, %VAR%, <var>) and a
    common prefix (DB_/DATABASE_/...) so `${DB_USER}`/`{{password}}`/
    `%DB_PASS%` — all common .env.example/docker-compose conventions just as
    real as the bare-caps one this was originally built for — normalize down
    to the same bare field name."""
    v = value.strip()
    # Double-brace first: stripping the single-brace `${...}` pattern first
    # would consume one brace of a `{{...}}` pair on its own (its trailing
    # `\}$` alternative matches any single closing brace, `${`-prefix or not),
    # leaving a dangling brace the double-brace pattern could no longer match.
    v = re.sub(r"^\{\{|\}\}$", "", v)
    v = re.sub(r"^\$\{|\}$", "", v)
    v = v.strip("%<>").strip().lower()
    for prefix in _COMMON_PLACEHOLDER_PREFIXES:
        if v.startswith(prefix):
            return v[len(prefix):]
    return v


def shannon_entropy(s: str) -> float:
    """Shannon entropy (bits per char) of a string."""
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


_HIGH_ENTROPY_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{20,}")

# Files where the *entropy* heuristic is almost pure noise: lockfiles are full of
# integrity hashes, minified bundles are one giant high-entropy blob, and
# vendored/build output isn't the developer's own code. The high-confidence
# regex pass still runs on these — a real AWS key in a lockfile is still real —
# but the low-confidence entropy pass is skipped. (Fixes the bulk of the
# false-positive entropy hits a real-world audit surfaced — mostly
# package-lock.json integrity hashes.)
_ENTROPY_SKIP_NAMES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "poetry.lock", "pipfile.lock", "cargo.lock", "composer.lock", "gemfile.lock",
    "go.sum", "flake.lock", "bun.lockb",
}
_ENTROPY_SKIP_SUFFIXES = (".min.js", ".min.css", ".map", ".lock")
_ENTROPY_SKIP_DIRS = {"dist", "build", "vendor", ".next", ".nuxt", "out", "node_modules", "coverage"}
# Pure-hex tokens of classic checksum lengths (md5/sha1/sha256/sha512) are
# digests, not credentials — skip them in the entropy pass.
_HASH_LEN = {32, 40, 64, 128}
_HEX_ONLY = re.compile(r"^[0-9a-f]+$")


# The token is part of a link, an inline image or a file's checksum.
_NOT_A_KEY = re.compile(r"(?:https?://[^\s'\"<>)]*|base64,[A-Za-z0-9+/=]*|\bsha(?:1|256|384|512)[-:][A-Za-z0-9+/=]*)$")


_NAME = re.compile(r"^(?:[A-Za-z]+|\d+)(?:[_\-/](?:[A-Za-z]+|\d+))*$")


def _entropy_low_signal(rel: str, lines: list[str]) -> bool:
    """True if the entropy pass should be skipped for this file (lockfile,
    minified bundle, or vendored/build output)."""
    p = rel.lower()
    name = p.rsplit("/", 1)[-1]
    if name.endswith((".md", ".mdx", ".rst")):  # prose, links and sample output
        return True
    if name in _ENTROPY_SKIP_NAMES or name.endswith(_ENTROPY_SKIP_SUFFIXES):
        return True
    if set(p.split("/")[:-1]) & _ENTROPY_SKIP_DIRS:
        return True
    # A word list: hundreds of lines, one word each.
    if name.endswith(".txt") and len(lines) > 200 and sum(" " not in ln.strip() and "=" not in ln for ln in lines) > 0.9 * len(lines):
        return True
    # Minified heuristic: an early very-long line with almost no whitespace.
    for ln in lines[:50]:
        if len(ln) > 1000 and (ln.count(" ") / len(ln)) < 0.02:
            return True
    return False


def _looks_like_hash(token: str) -> bool:
    return len(token) in _HASH_LEN and bool(_HEX_ONLY.match(token))


def _supabase_role(token: str) -> str | None:
    """The role inside a Supabase key, which is a JWT anyone can read."""
    try:
        body = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    except (ValueError, IndexError):
        return None
    if not isinstance(claims, dict) or not str(claims.get("iss", "")).startswith("supabase"):
        return None
    # The keys every local Supabase install shares protect nothing.
    return "anon" if claims["iss"] == "supabase-demo" else claims.get("role")


def _classify(label: str, sev: Severity, token: str) -> tuple[str, Severity] | None:
    """Tell Supabase's two keys apart: None for the one meant to be public."""
    role = _supabase_role(token) if label == "JWT" else None
    if role == "anon":
        return None
    return ("Supabase service key", Severity.CRITICAL) if role == "service_role" else (label, sev)


# Made-up passwords belong in tests. Real key formats are still reported there.
_TEST_FILE = re.compile(
    r"(?i)(?:^|/)(?:tests?|__tests__|e2e|spec|fixtures|__mocks__)/|\.(?:test|spec)\.\w+$|(?:^|/)test_|_test\.\w+$|conftest")
_LOCAL_HOST = re.compile(r"@(?:localhost|127\.0\.0\.1|\[::1\]|host\.docker\.internal|[a-z][a-z0-9_-]*)(?=[:/?'\"\s]|$)", re.I)
_DEFAULT_LOGIN = {"postgres", "root", "admin", "user", "username", "test", "password", "pass", "guest", "mysql", "mongo",
                  "redis", "secret", "dev", "docker", "example", "123456", "changethis"}


def _harmless(label: str, rel: str, line: str, m: re.Match) -> bool:
    """Looks like a secret by its shape, but protects nothing."""
    if label == "Generic Secret Assignment":
        if _TEST_FILE.search(rel):
            return True
        # RESET_PASSWORD: 'resetPassword' names a thing, it isn't one.
        name, _, value = re.split(r"\s*([:=])\s*", m.group(), maxsplit=1)
        value = value.strip("'\"")
        if _VARIABLE.match(value) or re.match(r"(?i)(?:fake|demo|change)[-_ ]|x-[a-z-]+$", value):
            return True
        return re.sub(r"[\W_]", "", name).lower() == re.sub(r"[\W_]", "", value).lower()
    if label == "DB Connection String w/ creds":
        # The login every copy of the database starts with, on this computer or in this compose file.
        user, password = m.group(1).lower(), m.group(2).lower()
        return bool(_LOCAL_HOST.match(line, m.end() - 1)) and (password == user or password in _DEFAULT_LOGIN)
    return label == "JWT" and _expired(m.group())


def _expired(token: str) -> bool:
    try:
        body = token.split(".")[1]
        exp = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))).get("exp")
        return isinstance(exp, (int, float)) and exp < time.time()
    except (ValueError, IndexError, AttributeError):
        return False


def _scan_text(rel: str, text: str) -> list[Finding]:
    findings: list[Finding] = []
    lines = text.splitlines()
    seen: set[tuple[str, int]] = set()

    for idx, line in enumerate(lines, start=1):
        # A minified/bundled JS file is very often exactly one line covering
        # the whole file — the high-confidence, format-precise regex patterns
        # below (AWS key, Stripe key, GitHub token, ...) are cheap, bounded,
        # single linear-scan matches even against a long line, so they still
        # run on it; only the entropy pass below (per-token, materially more
        # expensive) has its own separate, much lower length guard. This cap
        # exists purely to bound genuinely pathological/adversarial input.
        if len(line) > 200_000:
            continue
        known = False
        for label, sev, pat in _SECRET_PATTERNS:
            m = pat.search(line)
            if not m or (known and label == "Generic Secret Assignment"):  # already named for what it is
                continue
            known = True
            snippet = line.strip()[:160]
            if label == "Generic Secret Assignment" and _PLACEHOLDER.search(snippet):
                continue
            if label == "DB Connection String w/ creds" and _looks_like_placeholder_pair(m.group(1), m.group(2)):
                continue
            kind = None if _harmless(label, rel, line, m) else _classify(label, sev, m.group())
            if kind is None:
                seen.add((label, idx))  # known and harmless: no entropy hit either
                continue
            label, sev = kind
            key = (label, idx)
            if key in seen:
                continue
            seen.add(key)
            findings.append(Finding(
                title=f"Hardcoded secret: {label}",
                severity=sev,
                category="secret",
                detector="secrets",
                file=rel,
                line=idx,
                evidence=_mask(snippet),
                description=f"A {label} appears hardcoded in source. Hardcoded credentials "
                            f"can be extracted from the repository, its history, or shipped bundles.",
                fix="Move the secret to an environment variable or a secrets manager, "
                    "rotate the exposed credential, and purge it from git history.",
                cwe="CWE-798",
                confidence="high",
            ))

    # entropy pass — only on lines not already flagged, and skipped entirely for
    # low-signal files (lockfiles, minified bundles, vendored/build output).
    flagged_lines = {ln for _, ln in seen}
    odd: Finding | None = None
    also: list[int] = []
    if _entropy_low_signal(rel, lines):
        return findings
    for idx, line in enumerate(lines, start=1):
        if idx in flagged_lines or len(line) > 2000:
            continue
        for hit in _HIGH_ENTROPY_TOKEN.finditer(line):
            token = hit.group()
            if _PLACEHOLDER.search(token) or len(set(token)) < 12 or _looks_like_hash(token):
                continue
            # Names and paths have no digits, and a random key this long nearly always does.
            if not re.search(r"\d", token) or _NOT_A_KEY.search(line[:hit.end()]):
                continue
            # HTTP_422_UNPROCESSABLE_ENTITY, or the alphabet that codes are drawn from.
            if all(_NAME.match(part) for part in token.split("=") if part) or "abcdefgh" in token.lower():
                continue
            if shannon_entropy(token) >= 4.3:
                if odd is not None:  # one entry per file, which lists the other lines
                    also.append(idx)
                    break
                odd = Finding(
                    title="High-entropy string (possible secret)",
                    severity=Severity.LOW,
                    category="secret",
                    detector="secrets-entropy",
                    file=rel,
                    line=idx,
                    evidence=_mask(line.strip()[:160]),
                    description="A high-entropy string was found that resembles a credential or key "
                                "but matches no known format. Verify it is not a live secret.",
                    fix="If this is a credential, move it to a secret store and rotate it.",
                    cwe="CWE-798",
                    confidence="low",
                )
                break  # one entropy hit per line is enough
    if odd is not None:
        if also:
            shown = ", ".join(map(str, also[:10])) + (f" and {len(also) - 10} more" if len(also) > 10 else "")
            odd.description += f" This file has others, on line{'s' if len(also) > 1 else ''} {shown}."
            odd.metadata["also_on_lines"] = also
        findings.append(odd)
    return findings


def _mask(s: str) -> str:
    """Mask long credential-looking tokens in evidence so we don't echo secrets."""
    def repl(m: re.Match) -> str:
        tok = m.group(0)
        return tok[:4] + "•" * 6 + tok[-2:] if len(tok) > 12 else tok
    return _HIGH_ENTROPY_TOKEN.sub(repl, s)


def should_scan(filename: str) -> bool:
    """Whether a file is a text file worth a secrets pass. .env.local /
    .env.production … have no ".env" suffix (Path sees ".local"), so the
    dotenv family is matched by name."""
    name_lc = filename.lower()
    return (Path(name_lc).suffix in _TEXT_EXT or name_lc in _ALWAYS_SCAN
            or name_lc == ".env" or name_lc.startswith(".env."))


def scan_secrets(root: Path) -> list[Finding]:
    """Run the regex + entropy passes across the tree."""
    import os

    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fn in filenames:
            if not should_scan(fn):
                continue
            full = Path(dirpath) / fn
            try:
                if full.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = full.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(full.relative_to(root)).replace("\\", "/")
            findings.extend(_scan_text(rel, text))
    return findings


def scan_git_history(root: Path, max_commits: int = 200) -> list[Finding]:
    """Scan recent git history for secrets that were later removed."""
    try:
        from git import Repo
        from git.exc import GitCommandError
    except ImportError:
        return []

    try:
        repo = Repo(root)
    except Exception:
        return []
    if not repo.head.is_valid():
        return []

    findings: list[Finding] = []
    seen: set[str] = set()
    try:
        commits = list(repo.iter_commits(max_count=max_commits))
    except (GitCommandError, ValueError):
        return []

    # "Generic Secret Assignment" used to be excluded here with no comment
    # explaining why, defeating this function's own stated purpose (see
    # docstring) for exactly that pattern class — a plain
    # `password = "hunter2xyz"` committed then reverted is the single most
    # common "oops, committed a secret" shape, and it was never once caught
    # by history scanning, only by the working-tree scan (which by
    # definition can't see it once removed). Included now, with the same
    # placeholder filter the working-tree scan already applies to it.
    for commit in commits:
        try:
            diff_text = repo.git.show(commit.hexsha, "--unified=0", "--no-color")
        except Exception:
            continue
        for line in diff_text.splitlines():
            if not line.startswith("+") or line.startswith("+++"):
                continue
            for label, sev, pat in _SECRET_PATTERNS:
                m = pat.search(line)
                if not m:
                    continue
                if label == "Generic Secret Assignment" and _PLACEHOLDER.search(line.strip()[:160]):
                    continue
                if label == "DB Connection String w/ creds" and _looks_like_placeholder_pair(m.group(1), m.group(2)):
                    continue
                kind = _classify(label, sev, m.group())
                if kind is None:
                    continue
                label, sev = kind
                dedupe = f"{label}:{m.group(0)[:12]}"
                if dedupe in seen:
                    continue
                seen.add(dedupe)
                findings.append(Finding(
                    title=f"Secret in git history: {label}",
                    severity=sev if sev != Severity.CRITICAL else Severity.HIGH,
                    category="secret",
                    detector="secrets-git",
                    evidence=_mask(line.strip()[:160]),
                    description=f"A {label} was committed in {commit.hexsha[:8]} "
                                f"({commit.committed_datetime:%Y-%m-%d}). Even if removed from the "
                                f"working tree, it remains recoverable from history.",
                    fix="Rotate the credential immediately, then rewrite history "
                        "(git filter-repo / BFG) to purge it.",
                    cwe="CWE-798",
                    confidence="high",
                    metadata={"commit": commit.hexsha},
                ))
    return findings
