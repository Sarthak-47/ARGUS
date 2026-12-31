"""Export a ScanResult to HTML, JSON, Markdown, PDF, SARIF, SBOM, or a Jira
CSV import file.

HTML uses a Jinja2 template in the same look as the app, with its fonts inside. JSON is
the raw machine-readable model. Markdown suits GitHub issues/PRs. PDF is best-effort:
it renders only if an HTML->PDF backend (weasyprint) is installed, otherwise it
falls back to HTML with a clear note.

DefectDojo integration (roadmap v1.0.2) needs no new format: DefectDojo has a
built-in "SARIF" import type, so `argus scan --format sarif` (already built for
GitHub code scanning) is DefectDojo-compatible as-is — see the README.
"""

from __future__ import annotations

import csv
import io
import json
import time
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape
from markupsafe import Markup

from argus.layers import layer_of, layers_for, reach_of, source_of, worth_checking
from argus.models import Finding, ScanResult, Severity
from argus.report.core_art import core_svg

_TEMPLATE_DIR = Path(__file__).parent / "templates"


def _env() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "xml"]),
    )


_TOP_RISK_LIMIT = 5


_SMALL = ("no", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten")


_UNSURE = "Argus saw signs of these but couldn’t prove them, so look before you change anything."


def _count(n: int, one: str, many: str | None = None) -> str:
    return f"{_SMALL[n] if n < len(_SMALL) else n} {one if n == 1 else many or one + 's'}"


def _reach_text(f: Finding) -> str:
    """How far this one got, in the words the app uses."""
    reach = reach_of(f)
    src = source_of(f)
    if reach == "source" and src:
        line = f":{src['line']}" if src.get("line") else ""
        return f"Got in, through to {src['file']}{line}."
    if reach == "app":
        return "Got in."
    return "Not proven." if worth_checking(f) else "Found by reading."


def _finder(f: Finding) -> str:
    """The agent's own name, or the id of the check that read the files."""
    from argus.llm.orchestrator import AGENT_REGISTRY

    agent = AGENT_REGISTRY.get(f.detector.split(":", 1)[0])
    return agent.name if agent else f.detector


def _headline(result: ScanResult) -> str:
    reaches = [reach_of(f) for f in result.findings]
    deep, near = reaches.count("source"), reaches.count("app")
    if deep:
        return f"{_count(deep, 'attack')} reached your source code.".capitalize()
    if near:
        return f"{_count(near, 'attack')} got into the app.".capitalize()
    if result.findings:
        return f"{_count(len(result.findings), 'finding')}.".capitalize()
    return "Nothing found."


def _summary(result: ScanResult) -> str:
    if not result.findings:
        return "Nothing turned up in what Argus could check. That isn’t proof there’s nothing there."
    got = sum(1 for f in result.findings if reach_of(f))
    check = sum(1 for f in result.findings if worth_checking(f))
    read = len(result.findings) - got - check
    parts = [text for n, text in (
        (got, f"{_count(got, 'attack')} got in"),
        (read, f"{_count(read, 'problem')} turned up by reading"),
        (check, f"{_count(check, 'more is', 'more are') if got or read else _count(check, 'finding is', 'findings are')} worth checking"),
    ) if n]
    said = ", ".join(parts[:-1]) + (" and " if len(parts) > 1 else "") + parts[-1]
    return f"{said[0].upper()}{said[1:]}. Risk {result.risk_score} of 100, {result.risk_band.lower()}."


def _layer_sections(result: ScanResult, findings: list[Finding]) -> list[dict]:
    """Known problems under the layer they sit in, top down, layers with none
    included. What still needs a person to look comes after, in its own group."""
    out = []
    for layer in layers_for(result):
        here = [f for f in findings if layer_of(f) == layer["id"]]
        items = [f for f in here if not worth_checking(f)]
        unsure = len(here) - len(items)
        if not items:
            how = "Attacks came through here. Nothing else was found." if layer["reached"] else "Nothing found."
        elif layer["id"] == "app":
            how = f"{len(items)} got in"
        else:
            how = f"{len(items)} problem{'s' if len(items) != 1 else ''}"
        if unsure:
            how = f"{how}, {unsure} worth checking" if items else f"{unsure} worth checking, further down."
        out.append({"name": layer["name"], "how": how, "findings": items})
    if check := [f for f in findings if worth_checking(f)]:
        out.append({"name": "Worth checking", "how": f"{len(check)}. {_UNSURE}", "findings": check})
    return out


def _core(result: ScanResult) -> Markup:
    ids = [layer["id"] for layer in layers_for(result)]
    depth = {"app": 1, "source": 2}
    holes = [depth[r] for r in map(reach_of, result.findings) if r] if "app" in ids else []
    return Markup(core_svg(len(ids) or 1, holes))  # noqa: S704 - built from numbers only


def _fix_first(findings: list[Finding]) -> list[Finding]:
    return [f for f in findings if f.severity.value in ("CRITICAL", "HIGH") and not worth_checking(f)][:_TOP_RISK_LIMIT]


def _ctx(result: ScanResult) -> dict:
    sorted_findings = result.sorted_findings()
    # Leads the report before the full findings table — a reader should see
    # the handful of things that actually matter without scrolling past
    # every LOW/INFO finding first. Empty when there's nothing CRITICAL/HIGH:
    # a clean-ish scan's risk score already says everything an exec summary
    # needs to, and an empty "Fix first" section would just be noise.
    # Suspicions stay out of it: you check those before you fix them.
    top_risks = _fix_first(sorted_findings)
    return {
        "result": result,
        "target_name": Path(result.target.rstrip("/\\")).name or result.target,
        "headline": _headline(result),
        "summary": _summary(result),
        "core": _core(result),
        "layers": _layer_sections(result, sorted_findings),
        "reach": _reach_text,
        "finder": _finder,
        "top_risks": top_risks,
        "codebase": result.codebase_map,
        "generated": time.strftime("%Y-%m-%d %H:%M"),
        "version": __import__("argus").__version__,
    }


def to_html(result: ScanResult) -> str:
    return _env().get_template("report.html.j2").render(**_ctx(result))


def to_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


_PURL_TYPE = {"npm": "npm", "pypi": "pypi"}


def to_sbom(result: ScanResult) -> str:
    """CycloneDX 1.5 JSON SBOM from the package inventory collected at scan time."""
    import uuid

    components = []
    for pkg in result.sbom_components:
        purl_type = _PURL_TYPE.get(pkg["ecosystem"], pkg["ecosystem"])
        version = pkg["version"]
        purl = f"pkg:{purl_type}/{pkg['name']}@{version}" if version != "unknown" else f"pkg:{purl_type}/{pkg['name']}"
        components.append({
            "type": "library",
            "bom-ref": f"{pkg['ecosystem']}:{pkg['name']}@{version}",
            "name": pkg["name"],
            "version": version,
            "purl": purl,
        })

    return json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tools": [{"vendor": "Sarthak-47", "name": "Argus", "version": __import__("argus").__version__}],
            "component": {"type": "application", "name": result.target},
        },
        "components": components,
    }, indent=2)


def to_vex(result: ScanResult) -> str:
    """CycloneDX 1.5 VEX document (roadmap v0.4.4) — per-CVE exploitability
    statements riding on the reachability analysis (v0.4.2) already computes:
    a vulnerable package never imported in first-party code is ``not_affected``
    (justification ``code_not_reachable``); one that is imported (or whose
    reachability couldn't be determined) is ``exploitable``. Matches each
    dependency finding to its SBOM component by (ecosystem, package name) —
    not exact version — since the audited/resolved version (npm audit's
    lockfile-pinned version) and the declared manifest version SBOM components
    use can legitimately differ."""
    import uuid

    sbom_by_key = {
        (c["ecosystem"], c["name"].lower()): c for c in result.sbom_components
    }
    _ECOSYSTEM = {"npm-audit": "npm", "pip-audit": "pypi"}

    vulnerabilities = []
    for f in result.findings:
        pkg = f.metadata.get("package")
        if f.category != "dependency" or not pkg:
            continue
        ecosystem = _ECOSYSTEM.get(f.detector, "unknown")
        component = sbom_by_key.get((ecosystem, str(pkg).lower()))
        if component:
            bom_ref = f"{component['ecosystem']}:{component['name']}@{component['version']}"
        else:
            version = f.metadata.get("version", "unknown")
            bom_ref = f"{ecosystem}:{pkg}@{version}"

        vid = f.metadata.get("id") or f"argus-{ecosystem}-{pkg}".lower()
        reachable = f.metadata.get("reachable")
        analysis = (
            {"state": "not_affected", "justification": "code_not_reachable",
             "detail": "Argus's import-level reachability analysis found no reference "
                       "to this package in the scanned first-party code."}
            if reachable is False else
            # Import-level analysis can't show the vulnerable function is
            # called, so "imported" is not "exploitable" — claiming it would
            # overstate. in_triage is CycloneDX's state for "needs a person".
            {"state": "in_triage",
             "detail": "Package is imported in the scanned first-party code; whether the "
                       "vulnerable code path is used was not determined."}
            if reachable is True else
            {"state": "in_triage",
             "detail": "Reachability could not be determined."}
        )
        vulnerabilities.append({
            "bom-ref": f"vuln-{vid}",
            "id": vid,
            "source": {"name": f.detector or "argus"},
            "ratings": [{"source": {"name": "Argus"}, "severity": f.severity.value.lower()}],
            "description": f.description or f.title,
            "affects": [{"ref": bom_ref}],
            "analysis": analysis,
        })

    return json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "tools": [{"vendor": "Sarthak-47", "name": "Argus", "version": __import__("argus").__version__}],
            "component": {"type": "application", "name": result.target},
        },
        "vulnerabilities": vulnerabilities,
    }, indent=2)


_SARIF_LEVEL = {
    "CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note",
}


def to_sarif(result: ScanResult) -> str:
    """SARIF 2.1.0 output for GitHub code scanning / any SARIF consumer."""
    rules: dict[str, dict] = {}
    results: list[dict] = []

    for f in result.sorted_findings():
        rule_id = f.detector or f.category or "argus"
        if rule_id not in rules:
            rule = {
                "id": rule_id,
                "name": f.category or "finding",
                "shortDescription": {"text": f.title},
                "defaultConfiguration": {"level": _SARIF_LEVEL.get(f.severity.value, "note")},
                "properties": {"security-severity": str(f.cvss) if f.cvss else _severity_number(f.severity.value)},
            }
            if f.cwe:
                rule["properties"]["cwe"] = f.cwe
            rules[rule_id] = rule

        entry: dict = {
            "ruleId": rule_id,
            "level": _SARIF_LEVEL.get(f.severity.value, "note"),
            "message": {"text": _sarif_message(f)},
            "properties": {"severity": f.severity.value, "confidence": f.confidence},
        }
        if f.poc:
            entry["properties"]["poc_curl"] = f.poc.get("curl", "")
            entry["properties"]["poc_request"] = f.poc.get("request", "")
            entry["properties"]["poc_response"] = f.poc.get("response", "")
        if f.file:
            region = {"startLine": f.line} if f.line else {"startLine": 1}
            entry["locations"] = [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": region,
                }
            }]
        elif f.endpoint:
            entry["locations"] = [{
                "logicalLocations": [{"fullyQualifiedName": f.endpoint, "kind": "endpoint"}]
            }]
        results.append(entry)

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Argus",
                "informationUri": "https://github.com/Sarthak-47/ARGUS",
                "version": __import__("argus").__version__,
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }
    return json.dumps(sarif, indent=2)


def _severity_number(sev: str) -> str:
    # GitHub maps 'security-severity' 0-10 to its own buckets.
    return {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.0", "LOW": "3.0", "INFO": "1.0"}.get(sev, "1.0")


def _sarif_message(f) -> str:
    parts = [f.title]
    if f.description:
        parts.append(f.description)
    if f.fix:
        parts.append(f"Fix: {f.fix}")
    return " — ".join(parts)


def to_markdown(result: ScanResult) -> str:
    lines: list[str] = []
    a = lines.append
    a(f"# Argus Security Report — `{result.target}`\n")
    a(f"**Risk Score:** {result.risk_score}/100  **[{result.risk_band}]**  ")
    a(f"_Generated {time.strftime('%Y-%m-%d %H:%M')} · phase: {result.phase}_\n")

    counts = result.counts()
    a("| Severity | Count |")
    a("|---|---|")
    for s in Severity:
        a(f"| {s.value} | {counts[s.value]} |")
    a("")

    top_risks = _fix_first(result.sorted_findings())
    if top_risks:
        a("## Top Risks\n")
        for f in top_risks:
            a(f"- **[{f.severity.value}]** {f.title} — `{f.location}`")
        a("")

    if result.codebase_map:
        cm = result.codebase_map
        a("## Codebase\n")
        a(f"- Primary language: **{cm.primary_language or 'unknown'}**")
        a(f"- Files: {cm.file_count} · LOC: {cm.total_loc}")
        if cm.frameworks:
            a(f"- Frameworks: {', '.join(cm.frameworks)}")
        a("")

    known = [f for f in result.sorted_findings() if not worth_checking(f)]
    unsure = [f for f in result.sorted_findings() if worth_checking(f)]
    a("## Findings\n")
    for f in known + unsure:
        if unsure and f is unsure[0]:
            a(f"## Worth checking ({len(unsure)})\n")
            a(f"{_UNSURE}\n")
        a(f"### [{f.severity.value}] {f.title}")
        a(f"- **Location:** `{f.location}`  ")
        a(f"- **Detector:** {f.detector}" + (f" · **CWE:** {f.cwe}" if f.cwe else ""))
        if f.compliance:
            a(f"- **Compliance:** {f.compliance['asvs']} · {f.compliance['pci_dss']}")
        if f.metadata.get("llm_dismissed"):
            was = f.metadata.get("original_severity")
            a("- **Dismissed by AI**" + (f" (was {was})" if was else "") + f": {f.metadata.get('llm_dismiss_reason', '')}  ")
        if f.metadata.get("llm_dismissal_refused"):
            a(f"- **AI dismissal refused:** {f.metadata.get('llm_dismissal_refused_reason', '')}  ")
        if f.description:
            a(f"\n{f.description}\n")
        if f.evidence:
            a(f"```\n{f.evidence}\n```")
        if f.exploit:
            a(f"**Exploit:** {f.exploit}\n")
        if f.fix:
            a(f"**Fix:** {f.fix}\n")
        a("")
    return "\n".join(lines)


_JIRA_PRIORITY = {"CRITICAL": "Highest", "HIGH": "High", "MEDIUM": "Medium", "LOW": "Low", "INFO": "Lowest"}


def to_jira_csv(result: ScanResult) -> str:
    """A CSV importable via Jira's built-in CSV importer (Project settings ->
    External System Import -> CSV) — one row per finding, mapped to the
    standard fields Jira's importer recognizes out of the box: Summary,
    Description, Priority, Labels, Issue Type. No Jira API/credentials needed;
    the import is a manual upload, so this is a real integration Argus can
    produce without ever touching a live Jira instance.
    """
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["Summary", "Description", "Priority", "Labels", "Issue Type"])
    for f in result.sorted_findings():
        summary = f"[Argus] {f.title} ({f.location})"
        desc_parts = []
        if f.description:
            desc_parts.append(f.description)
        if f.evidence:
            desc_parts.append(f"Evidence: {f.evidence}")
        if f.fix:
            desc_parts.append(f"Suggested fix: {f.fix}")
        if f.cwe:
            desc_parts.append(f"CWE: {f.cwe}")
        if f.compliance:
            desc_parts.append(f"Compliance: {f.compliance['asvs']} / {f.compliance['pci_dss']}")
        labels = "argus " + f.category.replace(" ", "-") if f.category else "argus"
        writer.writerow([
            summary, "\n".join(desc_parts), _JIRA_PRIORITY.get(f.severity.value, "Medium"),
            labels, "Bug",
        ])
    return buf.getvalue()


def export(result: ScanResult, fmt: str, output_dir: str) -> Path:
    """Write the report in ``fmt`` to ``output_dir``. Returns the file path."""
    fmt = fmt.lower()
    out = Path(output_dir).expanduser().resolve()
    out.mkdir(parents=True, exist_ok=True)

    if fmt == "json":
        path = out / "report.json"
        path.write_text(to_json(result), encoding="utf-8")
        return path
    if fmt == "sarif":
        path = out / "argus.sarif"
        path.write_text(to_sarif(result), encoding="utf-8")
        return path
    if fmt == "sbom":
        path = out / "sbom.cdx.json"
        path.write_text(to_sbom(result), encoding="utf-8")
        return path
    if fmt == "vex":
        path = out / "vex.cdx.json"
        path.write_text(to_vex(result), encoding="utf-8")
        return path
    if fmt in ("md", "markdown"):
        path = out / "report.md"
        path.write_text(to_markdown(result), encoding="utf-8")
        return path
    if fmt == "jira":
        path = out / "jira-import.csv"
        path.write_text(to_jira_csv(result), encoding="utf-8")
        return path
    if fmt == "pdf":
        html = to_html(result)
        try:
            from weasyprint import HTML  # type: ignore

            path = out / "report.pdf"
            HTML(string=html).write_pdf(str(path))
            return path
        except Exception:
            # graceful fallback — write HTML and let the caller know
            path = out / "index.html"
            path.write_text(html, encoding="utf-8")
            return path

    # default: html
    path = out / "index.html"
    path.write_text(to_html(result), encoding="utf-8")
    return path
