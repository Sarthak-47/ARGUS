"""License policy: flag dependencies whose license your project doesn't accept.

Configured in the ``[licenses]`` table of ``.argus-policy.toml``::

    [licenses]
    deny  = ["GPL-*", "AGPL-*", "SSPL-*"]        # never acceptable
    allow = ["MIT", "Apache-2.0", "BSD-*", "ISC"] # optional: anything else is flagged
    unknown = "warn"                              # warn | ignore, for packages with no license data

Patterns are SPDX identifiers with ``*`` wildcards, compared case-insensitively.
SPDX expressions are honoured: ``MIT OR GPL-3.0-only`` is fine if either side
is acceptable, ``MIT AND GPL-3.0-only`` needs both.

The findings have category ``license``, so ``[[rules]]`` in the same file
decide whether they fail the build (``category = "license"``, ``action = "fail"``).

License data comes from package-lock.json (npm 7+ records it for every
package, transitive ones included) and, for pinned PyPI requirements, from
PyPI's package metadata. The PyPI lookup is skipped with ``ARGUS_OFFLINE=1``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path

import httpx

from argus.models import Finding, Severity
from argus.scanner.packages import Dep, collect_dependencies, offline

# PyPI classifiers -> SPDX, for packages that only declare a classifier.
_CLASSIFIERS = {
    "MIT License": "MIT", "Apache Software License": "Apache-2.0",
    "BSD License": "BSD-3-Clause", "ISC License (ISCL)": "ISC",
    "GNU General Public License v2 (GPLv2)": "GPL-2.0-only",
    "GNU General Public License v3 (GPLv3)": "GPL-3.0-only",
    "GNU General Public License v2 or later (GPLv2+)": "GPL-2.0-or-later",
    "GNU General Public License v3 or later (GPLv3+)": "GPL-3.0-or-later",
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
    "GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.1-or-later",
    "GNU Affero General Public License v3": "AGPL-3.0-only",
    "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "The Unlicense (Unlicense)": "Unlicense", "Python Software Foundation License": "PSF-2.0",
}
_ALIASES = {"apache 2.0": "Apache-2.0", "apache-2": "Apache-2.0", "apache license 2.0": "Apache-2.0",
            "bsd": "BSD-3-Clause", "mit license": "MIT", "gplv3": "GPL-3.0-only", "gplv2": "GPL-2.0-only"}


@dataclass
class LicensePolicy:
    deny: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    unknown: str = "warn"

    @property
    def active(self) -> bool:
        return bool(self.deny or self.allow)


def parse_license_policy(data: dict) -> LicensePolicy:
    section = data.get("licenses") if isinstance(data, dict) else None
    if not isinstance(section, dict):
        return LicensePolicy()
    def strs(v):
        return [str(x) for x in v] if isinstance(v, list) else []
    unknown = str(section.get("unknown", "warn")).lower()
    return LicensePolicy(strs(section.get("deny")), strs(section.get("allow")),
                         unknown if unknown in ("warn", "ignore") else "warn")


def _match(lic: str, patterns: list[str]) -> bool:
    return any(fnmatchcase(lic.lower(), p.lower()) for p in patterns)


def _alternatives(expr: str) -> list[list[str]]:
    """'(A OR B) AND C' -> [[A, C], [B, C]] — good enough for real package metadata."""
    expr = expr.strip()
    if not expr:
        return []
    m = re.fullmatch(r"\((.*)\)\s+AND\s+(.+)", expr)
    if m:
        return [alt + [m.group(2).strip()] for alt in _alternatives(m.group(1))]
    expr = expr.strip("()")
    return [[c.strip().strip("()") for c in re.split(r"\s+AND\s+", alt, flags=re.I)]
            for alt in re.split(r"\s+OR\s+|\s*/\s*", expr, flags=re.I)]


def judge(expr: str, policy: LicensePolicy) -> str:
    """'ok' | 'denied' | 'not-allowed' for one license expression."""
    alts = _alternatives(expr)
    verdicts = []
    for alt in alts:
        if any(_match(c, policy.deny) for c in alt):
            verdicts.append("denied")
        elif policy.allow and not all(_match(c, policy.allow) for c in alt):
            verdicts.append("not-allowed")
        else:
            return "ok"   # one acceptable alternative is enough
    return "denied" if "denied" in verdicts else "not-allowed"


def _normalize(raw) -> str | None:
    if isinstance(raw, dict):
        raw = raw.get("type")
    if isinstance(raw, list):
        raw = " OR ".join(str(x.get("type", x) if isinstance(x, dict) else x) for x in raw)
    if not raw or not isinstance(raw, str):
        return None
    raw = raw.strip()
    if raw.upper() in ("UNKNOWN", "UNLICENSED", "SEE LICENSE IN LICENSE", "") or raw.lower().startswith("see license"):
        return None
    return _ALIASES.get(raw.lower(), raw)


def _npm_licenses(root: Path, manifests: list[str]) -> dict[tuple[str, str], tuple[str | None, str]]:
    out: dict[tuple[str, str], tuple[str | None, str]] = {}
    for rel in manifests:
        if Path(rel).name.lower() not in ("package-lock.json", "npm-shrinkwrap.json"):
            continue
        try:
            data = json.loads((root / rel).read_text(encoding="utf-8", errors="ignore"))
        except (OSError, json.JSONDecodeError):
            continue
        for path, meta in (data.get("packages") or {}).items():
            if not path or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
            out[(name, str(meta.get("version", "")))] = (_normalize(meta.get("license")), rel)
    return out


def pypi_license(name: str, version: str | None, client: httpx.Client) -> str | None:
    url = f"https://pypi.org/pypi/{name}/{version}/json" if version else f"https://pypi.org/pypi/{name}/json"
    try:
        info = client.get(url, timeout=20.0).json().get("info") or {}
    except (httpx.HTTPError, ValueError):
        return None
    expr = _normalize(info.get("license_expression"))
    if expr:
        return expr
    lic = info.get("license") or ""
    if lic and len(lic) <= 60 and "\n" not in lic:   # a name, not the full license text
        n = _normalize(lic)
        if n:
            return n
    found = [_CLASSIFIERS[c.split(" :: ")[-1]] for c in info.get("classifiers") or []
             if c.startswith("License ::") and c.split(" :: ")[-1] in _CLASSIFIERS]
    return " OR ".join(dict.fromkeys(found)) or None


def scan_licenses(root: Path, manifests: list[str], policy: LicensePolicy,
                  client: httpx.Client | None = None) -> tuple[list[Finding], list[str]]:
    if not policy.active:
        return [], []
    found: dict[tuple[str, str], tuple[str | None, str]] = {
        ("npm:" + k[0], k[1]): v for k, v in _npm_licenses(root, manifests).items()}
    notes: list[str] = []
    deps, _ = collect_dependencies(root, manifests)
    pypi: list[Dep] = [d for d in deps if d.eco == "pypi"]
    if pypi and offline():
        notes.append("License check skipped PyPI packages (ARGUS_OFFLINE is set).")
    elif pypi:
        own = client is None
        client = client or httpx.Client(headers={"User-Agent": "argus-security-scanner"})
        try:
            for d in {(d.name.lower(), d.version): d for d in pypi}.values():
                found[("pypi:" + d.name, d.version or "")] = (pypi_license(d.name, d.version, client), d.manifest)
        finally:
            if own:
                client.close()

    findings: list[Finding] = []
    unknown: list[str] = []
    for (key, version), (lic, manifest) in sorted(found.items()):
        eco, name = key.split(":", 1)
        label = f"{name}@{version}" if version else name
        if lic is None:
            unknown.append(label)
            continue
        verdict = judge(lic, policy)
        if verdict == "ok":
            continue
        denied = verdict == "denied"
        findings.append(Finding(
            title=f"{'Denied' if denied else 'Unapproved'} license: {label} ({lic})",
            severity=Severity.HIGH if denied else Severity.MEDIUM,
            category="license", detector=f"license:{verdict}",
            file=manifest, evidence=f"{label} — {lic}",
            description=(f"`{name}` is licensed {lic}, which your license policy "
                         + ("denies." if denied else "doesn't list as allowed.")),
            fix="Replace the package, get an exception approved, or update [licenses] in "
                ".argus-policy.toml.",
            confidence="high",
        ))
    if unknown and policy.unknown == "warn":
        shown = ", ".join(unknown[:8]) + (f" and {len(unknown) - 8} more" if len(unknown) > 8 else "")
        findings.append(Finding(
            title=f"No license data for {len(unknown)} package{'s' if len(unknown) != 1 else ''}",
            severity=Severity.LOW, category="license", detector="license:unknown",
            evidence=shown[:200],
            description=f"These packages don't declare a license Argus could read: {shown}. "
                        "Your policy can't be checked against them.",
            fix="Check their license files by hand, or set unknown = \"ignore\" under [licenses].",
            confidence="medium",
        ))
    return findings, notes
