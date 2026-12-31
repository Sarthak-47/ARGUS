"""Known holes in the packages of PHP, Java and Ruby projects.

Reads the exact versions from composer.lock, Gemfile.lock, pom.xml and Gradle
files, and asks OSV.dev (the open vulnerability database that also feeds
GitHub's advisories) which of them have known holes. Nothing has to be
installed, and nothing is built or run. Only package names and versions are
sent, never code; ``ARGUS_OFFLINE=1`` skips it.
"""

from __future__ import annotations

import json
import os
import re
import tomllib
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path

import httpx

from argus.config.defaults import IGNORE_DIRS
from argus.models import Finding, Severity
from argus.scanner.packages import OSV_BATCH, offline

OSV_QUERY = "https://api.osv.dev/v1/query"
_TIMEOUT = 20.0
_BATCH = 500
_MAX_BYTES = 8_000_000
_SEVERITY = {"CRITICAL": Severity.CRITICAL, "HIGH": Severity.HIGH, "MODERATE": Severity.MEDIUM, "MEDIUM": Severity.MEDIUM,
             "LOW": Severity.LOW}
_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]


@dataclass(frozen=True)
class Package:
    eco: str  # OSV's name for the registry: Packagist, RubyGems or Maven
    name: str
    version: str
    file: str
    line: int = 0
    dev: bool = False
    direct: bool | None = None


def _line_of(text: str, needle: str) -> int:
    at = text.find(needle)
    return text.count("\n", 0, at) + 1 if at >= 0 else 0


# ---------------------------------------------------------------- reading the lists

def composer_lock(rel: str, text: str, manifest: str = "") -> list[Package]:
    try:
        data = json.loads(text)
        asked = json.loads(manifest) if manifest else {}
    except json.JSONDecodeError:
        return []
    named = {n.lower() for part in ("require", "require-dev") for n in (asked.get(part) or {})} if isinstance(asked, dict) else set()
    out = []
    for part, dev in (("packages", False), ("packages-dev", True)):
        for p in (data.get(part) if isinstance(data, dict) else None) or []:
            name, version = (p.get("name"), p.get("version")) if isinstance(p, dict) else (None, None)
            if isinstance(name, str) and isinstance(version, str) and re.match(r"v?\d", version):
                out.append(Package("Packagist", name.lower(), version.removeprefix("v"), rel, _line_of(text, f'"name": "{name}"'),
                                   dev, name.lower() in named if named else None))
    return out


def gemfile_lock(rel: str, text: str) -> list[Package]:
    out, asked = [], set()
    block = re.search(r"(?m)^DEPENDENCIES\n((?:  .*\n?)*)", text)
    if block:
        asked = {re.split(r"[ !(]", line.strip())[0] for line in block.group(1).splitlines() if line.strip()}
    section = ""
    for n, line in enumerate(text.splitlines(), start=1):
        if re.match(r"[A-Z]", line):
            section = line.strip()
        m = re.match(r"    ([\w.\-]+) \((\d[^)]*)\)$", line)  # four spaces: a package itself, not what it needs
        if m and section == "GEM":
            version = re.sub(r"-(?:x86|x64|arm|aarch64|java|universal|mingw|mswin).*$", "", m.group(2))
            out.append(Package("RubyGems", m.group(1), version, rel, n, False, m.group(1) in asked if asked else None))
    return list({(p.name, p.version): p for p in reversed(out)}.values())[::-1]


def _xml(text: str) -> ET.Element | None:
    if re.search(r"<!(?:DOCTYPE|ENTITY)", text):  # no pom needs one, and it's how XML bombs are made
        return None
    try:
        return ET.fromstring(re.sub(r'\sxmlns="[^"]*"', "", text, count=1))
    except ET.ParseError:
        return None


def pom_properties(text: str) -> dict[str, str]:
    root = _xml(text)
    if root is None:
        return {}
    props = {p.tag: (p.text or "").strip() for p in root.findall("./properties/*")}
    version = root.findtext("./version") or root.findtext("./parent/version") or ""
    return {"project.version": version.strip(), "version": version.strip(), **props}


def pom(rel: str, text: str, shared: dict[str, str] | None = None) -> tuple[list[Package], int]:
    """The packages with a version written down, and how many get theirs from elsewhere."""
    root = _xml(text)
    if root is None:
        return [], 0
    props = {**(shared or {}), **pom_properties(text)}

    def value(node: ET.Element, tag: str) -> str:
        said = (node.findtext(tag) or "").strip()
        for _ in range(4):
            said = re.sub(r"\$\{([^}]+)\}", lambda m: props.get(m.group(1), m.group()), said)
        return said

    out, unknown = [], 0
    managed: dict[str, str] = {}
    for d in root.findall("./dependencyManagement/dependencies/dependency"):
        managed[f"{value(d, 'groupId')}:{value(d, 'artifactId')}"] = value(d, "version")
    parent = root.find("./parent")
    boot = value(parent, "version") if parent is not None and value(parent, "artifactId") == "spring-boot-starter-parent" else ""
    if boot:
        out.append(Package("Maven", "org.springframework.boot:spring-boot", boot, rel, _line_of(text, "spring-boot-starter-parent"), direct=True))
    for d in root.iterfind(".//dependencies/dependency"):
        group, artifact = value(d, "groupId"), value(d, "artifactId")
        name = f"{group}:{artifact}"
        version = value(d, "version") or managed.get(name, "")
        if re.match(r"\d", version):
            out.append(Package("Maven", name, version, rel, _line_of(text, f"<artifactId>{artifact}</artifactId>"),
                               value(d, "scope") in ("test", "provided"), True))
        elif not (boot and group == "org.springframework.boot"):
            unknown += 1
    return list({(p.name, p.version): p for p in out}.values()), unknown


def gradle(rel: str, text: str) -> list[Package]:
    known = dict(re.findall(r"(?m)^\s*(?:(?:def|val|var|set|const)\s+)?['\"]?([\w.]+)['\"]?\s*[=,]\s*['\"](\d[\w.\-]*)['\"]", text))
    out = []
    for m in re.finditer(r"(?m)^\s*(\w+)\s*[( ]\s*(?:platform\()?['\"]([\w.\-]+):([\w.\-]+):([^'\":@]+)", text):
        version = re.sub(r"\$\{?([\w.]+)\}?", lambda v: known.get(v.group(1).split(".")[-1], v.group()), m.group(4))
        if re.match(r"\d[\w.\-]*$", version):
            out.append(Package("Maven", f"{m.group(2)}:{m.group(3)}", version, rel, text.count("\n", 0, m.start(2)) + 1,
                               "test" in m.group(1).lower(), True))
    boot = re.search(r"org\.springframework\.boot['\"]\)?\s*version\s*\(?['\"](\d[\w.\-]*)['\"]", text)
    if boot:
        out.append(Package("Maven", "org.springframework.boot:spring-boot", boot.group(1), rel, text.count("\n", 0, boot.start()) + 1, direct=True))
    return out


def gradle_lockfile(rel: str, text: str) -> list[Package]:
    return [Package("Maven", f"{m.group(1)}:{m.group(2)}", m.group(3), rel, text.count("\n", 0, m.start()) + 1,
                    all("test" in c.lower() for c in m.group(4).split(",")))
            for m in re.finditer(r"(?m)^([\w.\-]+):([\w.\-]+):(\d[^=\s]*)=(\S*)", text)]


def version_catalog(rel: str, text: str) -> list[Package]:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return []
    versions, out = data.get("versions") or {}, []
    for key, lib in (data.get("libraries") or {}).items():
        if isinstance(lib, str):
            parts = lib.split(":")
            name, version = ":".join(parts[:2]), parts[2] if len(parts) > 2 else ""
        elif isinstance(lib, dict):
            name = lib.get("module") or f"{lib.get('group', '')}:{lib.get('name', '')}"
            version = lib.get("version", "")
            if isinstance(version, dict):
                version = versions.get(version.get("ref", ""), "")
        else:
            continue
        if isinstance(version, str) and re.match(r"\d", version) and name.count(":") == 1:
            out.append(Package("Maven", name, version, rel, _line_of(text, f"{key} "), direct=True))
    return out


def collect(root: Path) -> tuple[list[Package], list[str]]:
    """Every package with a known version, and notes about the ones without."""
    files: dict[str, str] = {}
    wanted = {"composer.lock", "composer.json", "gemfile.lock", "gems.locked", "pom.xml", "build.gradle", "build.gradle.kts",
              "gradle.lockfile", "libs.versions.toml"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        for fn in sorted(filenames):
            path = Path(dirpath) / fn
            if fn.lower() not in wanted:
                continue
            try:
                if path.stat().st_size <= _MAX_BYTES:
                    files[str(path.relative_to(root)).replace("\\", "/")] = path.read_text(encoding="utf-8", errors="ignore").replace("\r\n", "\n")
            except OSError:
                continue
    out: list[Package] = []
    notes: list[str] = []
    shared: dict[str, str] = {}
    for rel, text in files.items():
        if rel.lower().endswith("pom.xml"):
            shared.update({k: v for k, v in pom_properties(text).items() if k not in ("version", "project.version")})
    unknown = 0
    for rel, text in files.items():
        folder, low = rel.rpartition("/")[0], rel.rpartition("/")[2].lower()
        beside = {r.rpartition("/")[2].lower(): t for r, t in files.items() if r.rpartition("/")[0] == folder}
        if low == "composer.lock":
            out += composer_lock(rel, text, beside.get("composer.json", ""))
        elif low == "composer.json" and "composer.lock" not in beside and re.search(r'"require"\s*:\s*\{[^}]*/', text):
            notes.append(f"{rel} has no composer.lock beside it, so Argus can't tell which versions are installed.")
        elif low in ("gemfile.lock", "gems.locked"):
            out += gemfile_lock(rel, text)
        elif low == "pom.xml":
            found, missing = pom(rel, text, shared)
            out += found
            unknown += missing
        elif low == "gradle.lockfile":
            out += gradle_lockfile(rel, text)
        elif low == "libs.versions.toml":
            out += version_catalog(rel, text)
        elif low.startswith("build.gradle") and "gradle.lockfile" not in beside:
            out += gradle(rel, text)
    if unknown:
        notes.append(f"{unknown} Maven package(s) get their version from a parent project, so Argus couldn't check them.")
    return out, notes


# ---------------------------------------------------------------- asking OSV

def _parts(version: str) -> list[tuple[int, int, str]]:
    """A version as something that sorts: numbers by value, and 1.0-beta before 1.0."""
    numbers = re.match(r"v?(\d+(?:\.\d+)*)", version)
    head = [int(n) for n in numbers.group(1).split(".")] if numbers else []
    while head and not head[-1]:  # 2.0.0 is 2
        head.pop()
    out = [(2, n, "") for n in head]
    for piece in re.findall(r"\d+|[a-zA-Z]+", version[numbers.end():] if numbers else version):
        low = piece.lower()
        if piece.isdigit():
            out.append((2, int(piece), ""))
        elif low not in ("final", "release", "ga", "jre", "android"):
            out.append((0, 0, low))
    return [*out, (1, 0, "")]


def fixed_in(vuln: dict, name: str, version: str) -> str | None:
    """The first version after this one that no longer has the hole."""
    later = [e["fixed"] for a in vuln.get("affected") or [] if (a.get("package") or {}).get("name", "").lower() == name.lower()
             for r in a.get("ranges") or [] if r.get("type") != "GIT" for e in r.get("events") or [] if e.get("fixed")]
    later = [v for v in later if _parts(v) > _parts(version)]
    return min(later, key=_parts) if later else None


def _severity(vuln: dict) -> Severity:
    if str(vuln.get("id", "")).startswith("MAL-"):
        return Severity.CRITICAL
    return _SEVERITY.get(str((vuln.get("database_specific") or {}).get("severity", "")).upper(), Severity.MEDIUM)


def _finding(p: Package, vulns: list[dict]) -> Finding:
    vulns = sorted(vulns, key=lambda v: _ORDER.index(_severity(v)), reverse=True)
    worst = _severity(vulns[0])
    if p.dev and worst in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM):
        worst = _ORDER[_ORDER.index(worst) - 1]
    fixes = [fixed_in(v, p.name, p.version) for v in vulns]
    target = max((f for f in fixes if f), key=_parts, default=None)
    said = [" ".join((v.get("summary") or str(v.get("details") or "")[:120] or v["id"]).split()).rstrip(".") for v in vulns]
    count = "a known hole" if len(vulns) == 1 else f"{len(vulns)} known holes"
    text = f"Version {p.version} has {count}: {'; '.join(said[:3])}{f' and {len(said) - 3} more' if len(said) > 3 else ''}."
    if p.dev:
        text += " It's only used for tests or building, so it matters less."
    elif p.direct is False:
        text += " Another package brings it in."
    ids = [next((a for a in v.get("aliases") or [] if a.startswith("CVE-")), v["id"]) for v in vulns]
    fix = f"Update {p.name} to {target} or later." if target else f"No fixed version is listed yet for {p.name}. See if you can do without it."
    if target and None in fixes:
        fix += " Some of the holes have no fixed version listed yet."
    return Finding(
        title=f"Vulnerable dependency: {p.name}", severity=worst, category="dependency", detector=f"osv:{p.eco.lower()}",
        file=p.file, line=p.line or None, evidence=f"{p.name} {p.version} ({', '.join(ids[:6])}{'…' if len(ids) > 6 else ''})",
        description=text, fix=fix, cwe="CWE-1395", confidence="high",
        references=[f"https://osv.dev/vulnerability/{v['id']}" for v in vulns[:6]],
        metadata={"package": p.name, "version": p.version, "fixed": target, "ids": ids})


def audit_server_packages(root: Path, client: httpx.Client | None = None) -> tuple[list[Finding], list[str]]:
    packages, notes = collect(Path(root))
    if not packages:
        return [], notes
    if offline():
        return [], [*notes, "PHP, Java and Ruby packages weren't checked for known holes (ARGUS_OFFLINE is set)."]
    by_key: dict[tuple[str, str, str], Package] = {}
    for p in packages:
        old = by_key.get((p.eco, p.name, p.version))
        if old is None or (old.dev and not p.dev):
            by_key[p.eco, p.name, p.version] = p
    own, client = client is None, client or httpx.Client(headers={"User-Agent": "argus-security-scanner"})
    keys = sorted(by_key)

    def ask(key: tuple[str, str, str]) -> dict:
        return {"package": {"ecosystem": key[0], "name": key[1]}, "version": key[2]}

    def look_up(key: tuple[str, str, str]) -> tuple[Package, list[dict]] | None:
        try:
            resp = client.post(OSV_QUERY, json=ask(key), timeout=_TIMEOUT)
            resp.raise_for_status()
            return by_key[key], [v for v in resp.json().get("vulns") or [] if not v.get("withdrawn")]
        except (httpx.HTTPError, ValueError):
            return None

    try:
        hit = []
        for i in range(0, len(keys), _BATCH):
            resp = client.post(OSV_BATCH, json={"queries": [ask(k) for k in keys[i:i + _BATCH]]}, timeout=_TIMEOUT)
            resp.raise_for_status()
            hit += [k for k, r in zip(keys[i:i + _BATCH], resp.json().get("results") or [], strict=False) if (r or {}).get("vulns")]
        with ThreadPoolExecutor(8) as pool:
            answers = list(pool.map(look_up, hit))
    except (httpx.HTTPError, ValueError) as exc:
        return [], [*notes, f"PHP, Java and Ruby packages weren't checked: OSV couldn't be reached ({type(exc).__name__})."]
    finally:
        if own:
            client.close()
    if None in answers:
        notes.append(f"{answers.count(None)} package(s) with known holes couldn't be looked up, so they're missing here.")
    return [_finding(p, vulns) for p, vulns in filter(None, answers) if vulns], notes
