"""Package reputation: known malware, and names that don't exist on the registry.

Two supply-chain risks that ordinary vulnerability audits miss:

* **Known-malicious packages.** OpenSSF's Malicious Packages project publishes
  every confirmed malicious npm/PyPI package (and hijacked version) to OSV as a
  ``MAL-`` advisory. Every locked or pinned package, transitive ones included,
  is checked against it in one batched OSV query.
* **Names that aren't on the public registry.** A dependency that doesn't
  exist publicly is either private (so anyone can publish a public package of
  the same name and pip's ``--extra-index-url`` or a misconfigured npm may pick
  it: dependency confusion) or made up, often by an AI assistant (so someone
  can register it and wait: slopsquatting).

Only package names and versions are sent, to api.osv.dev and the public
registries, never code. Set ``ARGUS_OFFLINE=1`` to skip all of it.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

import httpx

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

from argus.models import Finding, Severity
from argus.scanner.popular_packages import POPULAR_NPM, POPULAR_PYPI

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
_OSV_ECO = {"npm": "npm", "pypi": "PyPI"}
_TIMEOUT = 20.0
_BATCH = 1000
NEW_PACKAGE_DAYS = 30


def offline() -> bool:
    return os.environ.get("ARGUS_OFFLINE", "").strip().lower() in ("1", "true", "yes")


def normalize(eco: str, name: str) -> str:
    # PEP 503: PyPI names compare case-insensitively with -_. folded together.
    return re.sub(r"[-_.]+", "-", name).lower() if eco == "pypi" else name


@dataclass(frozen=True)
class Dep:
    eco: str            # "npm" | "pypi"
    name: str
    version: str | None  # exact version, or None when only a range is known
    manifest: str
    direct: bool


# ---------------------------------------------------------------- inventory

def _exact(spec: str) -> str | None:
    spec = spec.strip()
    m = re.fullmatch(r"=?=?\s*v?(\d+(?:\.\d+)*(?:[-+.][0-9A-Za-z.-]+)?)", spec)
    return m.group(1) if m else None


def _npm_manifest(root: Path, rel: str) -> list[Dep]:
    try:
        data = json.loads((root / rel).read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return []
    out = []
    for key in ("dependencies", "devDependencies", "optionalDependencies"):
        section = data.get(key) if isinstance(data, dict) else None
        for name, spec in (section.items() if isinstance(section, dict) else []):
            if not isinstance(spec, str) or re.match(r"^(?:file:|link:|git|https?:|workspace:|npm:|\.|/)", spec) \
                    or "/" in spec.split("#")[0] and not spec.startswith("@"):
                continue
            out.append(Dep("npm", name, _exact(spec), rel, True))
    return out


def _npm_lock(root: Path, rel: str) -> list[Dep]:
    try:
        data = json.loads((root / rel).read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return []
    out = []
    pkgs = data.get("packages") if isinstance(data, dict) else None
    if isinstance(pkgs, dict):  # lockfile v2/v3
        for path, meta in pkgs.items():
            if not path or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = meta.get("name") or path.rsplit("node_modules/", 1)[-1]
            if isinstance(meta.get("version"), str):
                out.append(Dep("npm", name, meta["version"], rel, False))
    else:  # lockfile v1
        def walk(deps):
            for name, meta in (deps or {}).items():
                if isinstance(meta, dict) and isinstance(meta.get("version"), str):
                    out.append(Dep("npm", name, meta["version"], rel, False))
                    walk(meta.get("dependencies"))
        walk(data.get("dependencies") if isinstance(data, dict) else None)
    return out


def _requirements(root: Path, rel: str) -> tuple[list[Dep], bool]:
    """Pinned/unpinned requirements, and whether an extra index is configured."""
    try:
        lines = (root / rel).read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return [], False
    out, extra_index = [], False
    for raw in lines:
        line = raw.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("--extra-index-url"):
            extra_index = True
        if line.startswith("-") or "://" in line or line.startswith((".", "/")) or " @ " in line:
            continue
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?\s*(.*)", line)
        if not m:
            continue
        spec = m.group(2).split(";", 1)[0].strip()
        version = spec[2:].strip() if spec.startswith("==") and "*" not in spec else None
        out.append(Dep("pypi", m.group(1), version, rel, True))
    return out, extra_index


def _poetry_lock(root: Path, rel: str) -> list[Dep]:
    try:
        data = tomllib.loads((root / rel).read_text(encoding="utf-8", errors="ignore"))
    except (OSError, tomllib.TOMLDecodeError):
        return []
    return [Dep("pypi", p["name"], str(p["version"]) if p.get("version") else None, rel, False)
            for p in data.get("package", []) if isinstance(p, dict) and p.get("name")]


def _pipfile_lock(root: Path, rel: str) -> list[Dep]:
    try:
        data = json.loads((root / rel).read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return []
    out = []
    for section in ("default", "develop"):
        for name, meta in (data.get(section) or {}).items():
            ver = meta.get("version", "") if isinstance(meta, dict) else ""
            out.append(Dep("pypi", name, ver[2:] if ver.startswith("==") else None, rel, False))
    return out


def collect_dependencies(root: Path, manifests: list[str]) -> tuple[list[Dep], set[str]]:
    """Every npm/PyPI dependency Argus can read, and manifests that use an extra index."""
    deps: list[Dep] = []
    extra: set[str] = set()
    for rel in manifests:
        name = Path(rel).name.lower()
        if name == "package.json":
            deps += _npm_manifest(root, rel)
        elif name in ("package-lock.json", "npm-shrinkwrap.json"):
            deps += _npm_lock(root, rel)
        elif name.endswith(".txt") and "requirements" in name:
            found, has_extra = _requirements(root, rel)
            deps += found
            if has_extra:
                extra.add(rel)
        elif name == "poetry.lock":
            deps += _poetry_lock(root, rel)
        elif name == "pipfile.lock":
            deps += _pipfile_lock(root, rel)
    return deps, extra


# ---------------------------------------------------------------- lookups

def osv_malware(deps: list[Dep], client: httpx.Client) -> dict[tuple[str, str, str | None], list[str]]:
    """MAL- advisory ids per (eco, name, version) from one batched OSV query."""
    keys = sorted({(d.eco, d.name, d.version) for d in deps}, key=str)
    hits: dict[tuple[str, str, str | None], list[str]] = {}
    for i in range(0, len(keys), _BATCH):
        chunk = keys[i:i + _BATCH]
        queries = []
        for eco, name, version in chunk:
            q: dict = {"package": {"name": name, "ecosystem": _OSV_ECO[eco]}}
            if version:
                q["version"] = version
            queries.append(q)
        resp = client.post(OSV_BATCH, json={"queries": queries}, timeout=_TIMEOUT)
        resp.raise_for_status()
        for key, res in zip(chunk, resp.json().get("results", [])):
            ids = [v["id"] for v in (res or {}).get("vulns", []) or [] if str(v.get("id", "")).startswith("MAL-")]
            if ids:
                hits[key] = ids
    return hits


def osv_detail(vid: str, client: httpx.Client) -> dict:
    try:
        resp = client.get(OSV_VULN.format(vid), timeout=_TIMEOUT)
        return resp.json() if resp.status_code == 200 else {}
    except (httpx.HTTPError, ValueError):
        return {}


def registry_exists(eco: str, name: str, client: httpx.Client) -> bool | None:
    """True/False when the public registry answered, None when it couldn't be reached."""
    if eco == "npm":
        url = f"https://registry.npmjs.org/-/package/{quote(name, safe='@')}/dist-tags"
    else:
        url = f"https://pypi.org/pypi/{quote(name)}/json"
    try:
        resp = client.head(url, timeout=_TIMEOUT, follow_redirects=True) if eco == "pypi" \
            else client.get(url, timeout=_TIMEOUT)
    except httpx.HTTPError:
        return None
    if resp.status_code == 404:
        return False
    return True if resp.status_code < 400 else None


def first_published(eco: str, name: str, client: httpx.Client) -> datetime | None:
    try:
        if eco == "npm":
            data = client.get(f"https://registry.npmjs.org/{quote(name, safe='@')}",
                              timeout=_TIMEOUT).json()
            created = (data.get("time") or {}).get("created")
            return datetime.fromisoformat(created.replace("Z", "+00:00")) if created else None
        data = client.get(f"https://pypi.org/pypi/{quote(name)}/json", timeout=_TIMEOUT).json()
        times = [f.get("upload_time_iso_8601") for files in (data.get("releases") or {}).values()
                 for f in files if f.get("upload_time_iso_8601")]
        return min(datetime.fromisoformat(t.replace("Z", "+00:00")) for t in times) if times else None
    except (httpx.HTTPError, ValueError, AttributeError, TypeError):
        return None


def _popular(eco: str, name: str) -> bool:
    return (name.lower() in POPULAR_NPM) if eco == "npm" else (normalize("pypi", name) in POPULAR_PYPI)


def _affected_summary(detail: dict) -> str:
    for aff in detail.get("affected", []) or []:
        vers = aff.get("versions") or []
        if vers:
            return "versions " + ", ".join(vers[:6]) + ("…" if len(vers) > 6 else "")
        for r in aff.get("ranges", []) or []:
            events = r.get("events", [])
            if events and events[0].get("introduced") == "0" and not any("fixed" in e for e in events):
                return "every version"
    return "see the advisory"


# ---------------------------------------------------------------- `argus check`

@dataclass
class PackageReport:
    eco: str
    name: str
    version: str | None
    exists: bool | None = None
    first_published: datetime | None = None
    malware: list[dict] = field(default_factory=list)   # {id, summary, affected}
    typosquat_of: str | None = None
    errors: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        if self.malware:
            return "malicious"
        if self.exists is False:
            return "missing"
        if self.typosquat_of or self.is_new:
            return "caution"
        return "ok" if self.exists else "unknown"

    @property
    def is_new(self) -> bool:
        if not self.first_published:
            return False
        return (datetime.now(timezone.utc) - self.first_published).days < NEW_PACKAGE_DAYS

    def to_dict(self) -> dict:
        return {
            "ecosystem": self.eco, "name": self.name, "version": self.version,
            "verdict": self.verdict, "exists_on_registry": self.exists,
            "first_published": self.first_published.isoformat() if self.first_published else None,
            "malware": self.malware, "looks_like": self.typosquat_of, "errors": self.errors,
        }


def check_package(eco: str, name: str, version: str | None = None,
                  client: httpx.Client | None = None) -> PackageReport:
    from argus.scanner.supplychain import _typosquat_match

    eco = eco.lower()
    if eco not in _OSV_ECO:
        raise ValueError("ecosystem must be npm or pypi")
    report = PackageReport(eco, name, version)
    allow = POPULAR_NPM if eco == "npm" else POPULAR_PYPI
    report.typosquat_of = _typosquat_match(normalize(eco, name), allow)
    if offline():
        report.errors.append("ARGUS_OFFLINE is set, so only the offline look-alike check ran.")
        return report
    own = client is None
    client = client or httpx.Client(headers={"User-Agent": "argus-security-scanner"})
    try:
        report.exists = registry_exists(eco, name, client)
        if report.exists:
            report.first_published = first_published(eco, name, client)
        try:
            for vid in osv_malware([Dep(eco, name, version, "", True)], client).get((eco, name, version), []):
                detail = osv_detail(vid, client)
                report.malware.append({"id": vid, "summary": detail.get("summary", ""),
                                       "affected": _affected_summary(detail)})
        except (httpx.HTTPError, ValueError) as exc:
            report.errors.append(f"OSV lookup failed: {exc}")
        if report.exists is None:
            report.errors.append("The package registry couldn't be reached.")
    finally:
        if own:
            client.close()
    return report


# ---------------------------------------------------------------- scan step

def scan_packages(root: Path, manifests: list[str], client: httpx.Client | None = None
                  ) -> tuple[list[Finding], list[str]]:
    deps, extra_index = collect_dependencies(root, manifests)
    if not deps:
        return [], []
    if offline():
        return [], ["Malware and registry checks skipped (ARGUS_OFFLINE is set)."]
    findings: list[Finding] = []
    notes: list[str] = []
    own = client is None
    client = client or httpx.Client(headers={"User-Agent": "argus-security-scanner"})
    try:
        try:
            hits = osv_malware(deps, client)
        except (httpx.HTTPError, ValueError) as exc:
            hits = {}
            notes.append(f"Known-malware check skipped: OSV couldn't be reached ({type(exc).__name__}).")
        by_key: dict[tuple, Dep] = {}
        for d in deps:
            by_key.setdefault((d.eco, d.name, d.version), d)
        for key, ids in hits.items():
            dep = by_key[key]
            detail = osv_detail(ids[0], client)
            exact = dep.version is not None
            label = f"{dep.name}@{dep.version}" if exact else dep.name
            findings.append(Finding(
                title=f"Known malicious package: {label}",
                severity=Severity.CRITICAL if exact else Severity.HIGH,
                category="supply-chain", detector="packages:malware",
                file=dep.manifest, evidence=f"{label} — {', '.join(ids)}",
                description=(detail.get("summary") or "This package is listed as malware.")
                + f" OpenSSF's malicious-packages list covers {_affected_summary(detail)}."
                + ("" if exact else " Only a version range is declared here, so check which "
                   "version is actually installed."),
                fix="Remove it, rotate any credentials on machines or CI runners that installed "
                    "it, and check for persistence; reinstalling a clean version isn't enough.",
                cwe="CWE-506", confidence="high" if exact else "medium",
                references=[f"https://osv.dev/vulnerability/{i}" for i in ids],
            ))

        direct = {(d.eco, normalize(d.eco, d.name)): d for d in deps if d.direct}
        private_scopes = _npm_private_scopes(root)
        unknown = 0
        for (eco, _), dep in sorted(direct.items()):
            if _popular(eco, dep.name) or (eco == "npm" and dep.name.split("/")[0] in private_scopes):
                continue
            exists = registry_exists(eco, dep.name, client)
            if exists is None:
                unknown += 1
                continue
            if exists:
                continue
            registry = "npm" if eco == "npm" else "PyPI"
            confusion = eco == "pypi" and dep.manifest in extra_index
            findings.append(Finding(
                title=f"Dependency '{dep.name}' isn't on {registry}"
                      + (" (dependency confusion)" if confusion else ""),
                severity=Severity.HIGH if confusion else Severity.MEDIUM,
                category="supply-chain", detector="packages:not-on-registry",
                file=dep.manifest, evidence=f"{dep.name} — no such package on {registry}",
                description=(
                    f"Nobody has published `{dep.name}` on {registry}. If it's an internal "
                    "package, anyone can publish a public one with this name"
                    + (", and with --extra-index-url pip installs whichever index has the "
                       "higher version" if confusion else
                       " and a misconfigured install will fetch it")
                    + ". If it's a name an AI assistant suggested, it doesn't exist, and "
                    "attackers register such names to catch the next install."),
                fix=("Use --index-url (one index) instead of --extra-index-url, or reserve the "
                     "name on PyPI." if confusion else
                     f"If it's internal, publish it under a scope you own or reserve the name on "
                     f"{registry}; if it came from an AI suggestion, find the real package."),
                cwe="CWE-427" if confusion else "CWE-829",
                confidence="high" if confusion else "medium",
            ))
        if unknown:
            notes.append(f"Couldn't reach the package registry for {unknown} dependenc"
                         f"{'y' if unknown == 1 else 'ies'}; they weren't checked.")
    finally:
        if own:
            client.close()
    return findings, notes


def _npm_private_scopes(root: Path) -> set[str]:
    """Scopes routed to a private registry by the repo's .npmrc (@scope:registry=…)."""
    try:
        text = (root / ".npmrc").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return set()
    return set(re.findall(r"^\s*(@[^:\s]+):registry\s*=", text, re.M))
