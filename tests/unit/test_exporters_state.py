"""Tests for report exporters and last-scan persistence."""

from __future__ import annotations

import json

import pytest

from argus.models import Finding, ScanResult, Severity
from argus.report.core_art import core_svg
from argus.report.exporters import to_html, to_json, to_markdown, to_sarif, to_jira_csv, to_vex, export
from argus.state import save_result, load_result, load_history, history_path


def _sample() -> ScanResult:
    r = ScanResult(target="github.com/user/app", phase="scan")
    r.add(Finding(
        title="SQL injection in /users", severity=Severity.CRITICAL,
        category="injection", detector="rule:py-sql-fstring", file="app.py", line=7,
        evidence="cur.execute('... ' + name)", description="User input flows into SQL.",
        fix="Use parameterised queries.", cwe="CWE-89",
        poc={"type": "http", "curl": "curl -i -X GET 'http://t/users?name=x'",
             "request": "GET http://t/users?name=x", "response": "HTTP 500\nSQL syntax error"},
    ))
    r.add(Finding(title="Weak hash", severity=Severity.MEDIUM, category="crypto"))
    return r


def test_to_json_is_valid_and_complete():
    data = json.loads(to_json(_sample()))
    assert data["risk_score"] == 86  # CRITICAL floor (85) + small breadth bonus for the MEDIUM
    assert data["counts"]["CRITICAL"] == 1
    assert data["findings"][0]["cwe"] == "CWE-89"


def test_to_markdown_contains_headings():
    md = to_markdown(_sample())
    assert "# Argus Security Report" in md
    assert "SQL injection in /users" in md
    assert "CWE-89" in md


def test_to_markdown_top_risks_before_full_findings():
    md = to_markdown(_sample())
    assert "## Top Risks" in md
    assert md.index("## Top Risks") < md.index("## Findings")


def test_to_markdown_top_risks_excludes_medium_and_below():
    r = ScanResult(target="t", phase="scan")
    r.add(Finding(title="Only a medium issue", severity=Severity.MEDIUM, category="misc"))
    md = to_markdown(r)
    assert "## Top Risks" not in md


def test_to_html_renders_branding_and_findings():
    html = to_html(_sample())
    assert "Argus" in html
    assert "SQL injection in /users" in html
    assert "Two findings." in html
    assert "http" not in html.split("</style>")[0]  # the fonts come with the file


def test_to_html_renders_poc_when_present():
    html = to_html(_sample())
    assert "Try it" in html
    assert "curl -i -X GET" in html


def test_to_html_renders_compliance_tags():
    # _sample()'s SQLi finding carries CWE-89 -> ASVS V5.3.4 / PCI-DSS 6.2.4
    html = to_html(_sample())
    assert "ASVS V5.3.4" in html
    assert "PCI-DSS 6.2.4" in html


def test_to_markdown_renders_compliance_line():
    md = to_markdown(_sample())
    assert "ASVS V5.3.4" in md
    assert "PCI-DSS 6.2.4" in md


def test_to_html_top_risks_appears_before_full_findings_table():
    html = to_html(_sample())
    assert "SQL injection in /users" in html
    assert html.index("Fix first") < html.index("<h2>Source code</h2>")


def test_to_html_top_risks_excludes_medium_and_below():
    r = ScanResult(target="t", phase="scan")
    r.add(Finding(title="Only a medium issue", severity=Severity.MEDIUM, category="misc"))
    html = to_html(r)
    assert "Fix first" not in html


def test_to_html_top_risks_capped_at_five():
    r = ScanResult(target="t", phase="scan")
    for i in range(8):
        r.add(Finding(title=f"Critical issue {i}", severity=Severity.CRITICAL,
                       category="misc", file=f"f{i}.py", line=1))
    html = to_html(r)
    assert html.count("Critical issue") == 5 + 8  # 5 to fix first + all 8 under their layer


def test_to_html_says_how_far_each_attack_got():
    r = ScanResult(target="t", phase="audit")
    r.add(Finding(title="Traced", severity=Severity.HIGH, detector="sstiprober", confirmed=True,
                  endpoint="GET /greet", metadata={"source": {"file": "app.py", "line": 88}}))
    r.add(Finding(title="Proven", severity=Severity.HIGH, detector="ssrfprober:callback", confirmed=True))
    r.add(Finding(title="Maybe", severity=Severity.LOW, detector="idorhunter"))
    r.add(Finding(title="Weak hash", severity=Severity.LOW, detector="rule:md5", file="app.py", line=3))
    html = to_html(r)
    assert "One attack reached your source code." in html
    assert "Two attacks got in, one problem turned up by reading and one more is worth checking." in html
    assert "Got in, through to app.py:88." in html
    assert "Found by SSTIProber" in html
    assert "1 worth checking" in html


def test_to_html_empty_result_is_not_called_safe():
    html = to_html(ScanResult(target="t", phase="scan"))
    assert "Nothing found." in html
    assert "That isn’t proof" in html
    assert "<main>" not in html


@pytest.mark.parametrize("layers", range(1, 8))
def test_core_has_one_slice_per_layer_and_holes_stop_where_proven(layers):
    svg = core_svg(layers, [])
    assert svg.count("<g ") == layers
    assert 'class="ring"' not in svg
    for depth in range(1, min(layers, 2) + 1):
        assert core_svg(layers, [depth]).count('class="ring"') == depth


def test_to_sarif_is_valid_2_1_0():
    data = json.loads(to_sarif(_sample()))
    assert data["version"] == "2.1.0"
    run = data["runs"][0]
    assert run["tool"]["driver"]["name"] == "Argus"
    assert len(run["results"]) == 2
    # CRITICAL/HIGH map to error level
    levels = {r["level"] for r in run["results"]}
    assert "error" in levels


def test_to_sarif_includes_poc_properties():
    data = json.loads(to_sarif(_sample()))
    results = data["runs"][0]["results"]
    with_poc = [r for r in results if "poc_curl" in r["properties"]]
    assert len(with_poc) == 1
    assert "curl -i -X GET" in with_poc[0]["properties"]["poc_curl"]


def test_to_sarif_file_based_finding_has_physical_location():
    data = json.loads(to_sarif(_sample()))
    results = data["runs"][0]["results"]
    located = [r for r in results if "locations" in r]
    assert located and "physicalLocation" in located[0]["locations"][0]


def test_export_writes_each_format(tmp_path):
    r = _sample()
    for fmt, name in [("html", "index.html"), ("json", "report.json"),
                      ("markdown", "report.md"), ("sarif", "argus.sarif"),
                      ("sbom", "sbom.cdx.json"), ("vex", "vex.cdx.json"),
                      ("jira", "jira-import.csv")]:
        path = export(r, fmt, str(tmp_path / fmt))
        assert path.exists() and path.name == name


def test_to_jira_csv_has_expected_columns_and_rows():
    import csv
    import io

    text = to_jira_csv(_sample())
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0] == ["Summary", "Description", "Priority", "Labels", "Issue Type"]
    assert len(rows) == 3  # header + 2 findings
    summaries = [r[0] for r in rows[1:]]
    assert any("SQL injection in /users" in s for s in summaries)


def test_to_jira_csv_maps_severity_to_priority():
    import csv
    import io

    rows = list(csv.reader(io.StringIO(to_jira_csv(_sample()))))
    by_summary = {r[0]: r for r in rows[1:]}
    critical_row = next(r for s, r in by_summary.items() if "SQL injection" in s)
    medium_row = next(r for s, r in by_summary.items() if "Weak hash" in s)
    assert critical_row[2] == "Highest"
    assert medium_row[2] == "Medium"


def test_to_jira_csv_includes_fix_and_cwe_in_description():
    rows_text = to_jira_csv(_sample())
    assert "Use parameterised queries." in rows_text
    assert "CWE-89" in rows_text


def test_to_jira_csv_escapes_commas_and_quotes_safely():
    import csv
    import io

    r = ScanResult(target="t", phase="scan")
    r.add(Finding(title='Issue, with "quotes" and, commas', severity=Severity.HIGH,
                  category="c", description="Line one,\nline two with \"quotes\""))
    rows = list(csv.reader(io.StringIO(to_jira_csv(r))))
    assert 'Issue, with "quotes" and, commas' in rows[1][0]


def _sample_with_deps() -> ScanResult:
    r = ScanResult(target="github.com/user/app", phase="scan")
    r.sbom_components = [
        {"name": "lodash", "version": "4.17.21", "ecosystem": "npm"},
        {"name": "requests", "version": "2.31.0", "ecosystem": "pypi"},
    ]
    r.add(Finding(
        title="Vulnerable dependency: lodash", severity=Severity.HIGH,
        category="dependency", detector="npm-audit", description="Prototype pollution.",
        metadata={"package": "lodash", "reachable": True},
    ))
    r.add(Finding(
        title="Vulnerable dependency: requests 2.31.0", severity=Severity.CRITICAL,
        category="dependency", detector="pip-audit", description="SSRF via redirects.",
        metadata={"package": "requests", "version": "2.31.0", "id": "GHSA-xxxx", "reachable": False},
    ))
    return r


def test_to_vex_is_valid_cyclonedx():
    data = json.loads(to_vex(_sample_with_deps()))
    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.5"
    assert len(data["vulnerabilities"]) == 2


def test_to_vex_imported_dependency_is_in_triage_not_exploitable():
    # Import-level reachability can't prove the vulnerable path is used, so
    # VEX must not claim "exploitable".
    data = json.loads(to_vex(_sample_with_deps()))
    lodash_vuln = next(v for v in data["vulnerabilities"] if "lodash" in v["affects"][0]["ref"])
    assert lodash_vuln["analysis"]["state"] == "in_triage"
    assert lodash_vuln["affects"][0]["ref"] == "npm:lodash@4.17.21"


def test_to_vex_unreachable_dependency_marked_not_affected():
    data = json.loads(to_vex(_sample_with_deps()))
    req_vuln = next(v for v in data["vulnerabilities"] if "requests" in v["affects"][0]["ref"])
    assert req_vuln["analysis"]["state"] == "not_affected"
    assert req_vuln["analysis"]["justification"] == "code_not_reachable"
    assert req_vuln["id"] == "GHSA-xxxx"
    assert req_vuln["affects"][0]["ref"] == "pypi:requests@2.31.0"


def test_to_vex_ignores_non_dependency_findings():
    r = _sample()  # SQLi + crypto findings, no dependency category
    data = json.loads(to_vex(r))
    assert data["vulnerabilities"] == []


def test_export_pdf_falls_back_to_html_without_weasyprint(tmp_path):
    # weasyprint isn't a hard dependency — this dev environment doesn't have
    # it installed, which is exactly the case the fallback exists for.
    path = export(_sample(), "pdf", str(tmp_path))
    assert path.exists()
    # Whichever branch ran, the caller (argus/pipeline.py's _export) detects
    # a fallback purely by suffix mismatch — assert that contract holds.
    if path.suffix != ".pdf":
        assert path.name == "index.html"
        assert "Argus" in path.read_text(encoding="utf-8")


def test_state_save_load_roundtrip():
    r = _sample()
    save_result(r)
    loaded = load_result()
    assert loaded is not None
    assert loaded.target == "github.com/user/app"
    assert loaded.risk_score == 86
    assert loaded.sorted_findings()[0].title == "SQL injection in /users"


def test_state_save_load_roundtrip_preserves_poc():
    save_result(_sample())
    loaded = load_result()
    top = loaded.sorted_findings()[0]
    assert top.poc.get("curl") == "curl -i -X GET 'http://t/users?name=x'"


def test_state_save_load_roundtrip_preserves_metadata():
    r = ScanResult(target="t", phase="scan")
    r.add(Finding(title="X", severity=Severity.HIGH, category="c", file="f.py", line=1,
                  metadata={"llm_enriched": True}))
    r.add(Finding(title="X", severity=Severity.HIGH, category="c", file="f.py", line=1,
                  detector="semgrep"))  # collides -> merges, producing merged_count/merged_detectors
    save_result(r)
    loaded = load_result()
    top = loaded.sorted_findings()[0]
    assert top.metadata.get("llm_enriched") is True
    assert top.metadata.get("merged_count") == 2
    assert "semgrep" in top.metadata.get("merged_detectors", [])


def test_load_result_none_when_absent():
    assert load_result() is None


def test_state_save_load_roundtrip_preserves_sbom_components():
    r = ScanResult(target="t", phase="scan")
    r.sbom_components = [{"name": "react", "version": "18.2.0", "ecosystem": "npm"}]
    save_result(r)
    loaded = load_result()
    assert loaded.sbom_components == [{"name": "react", "version": "18.2.0", "ecosystem": "npm"}]


def test_save_result_appends_to_history():
    save_result(_sample())
    entries = load_history()
    assert len(entries) == 1
    assert entries[0]["target"] == "github.com/user/app"
    assert entries[0]["risk_score"] == 86
    assert entries[0]["counts"]["CRITICAL"] == 1


def test_history_filters_by_target():
    save_result(ScanResult(target="repo-a", phase="scan"))
    save_result(ScanResult(target="repo-b", phase="scan"))
    save_result(ScanResult(target="repo-a", phase="attack"))

    only_a = load_history(target="repo-a")
    assert len(only_a) == 2
    assert all(e["target"] == "repo-a" for e in only_a)


def test_history_respects_limit_and_recency_order():
    for i in range(5):
        save_result(ScanResult(target=f"repo-{i}", phase="scan"))

    entries = load_history(limit=2)
    assert len(entries) == 2
    # most recent two, oldest-first within that window
    assert entries[0]["target"] == "repo-3"
    assert entries[1]["target"] == "repo-4"


def test_history_is_capped_at_history_limit(monkeypatch):
    monkeypatch.setattr("argus.state._HISTORY_LIMIT", 3)
    for i in range(10):
        save_result(ScanResult(target=f"repo-{i}", phase="scan"))

    all_entries = load_history(limit=1000)
    assert len(all_entries) == 3
    assert [e["target"] for e in all_entries] == ["repo-7", "repo-8", "repo-9"]


def test_load_history_empty_when_absent():
    assert load_history() == []


def test_history_survives_corrupt_line(tmp_path):
    save_result(ScanResult(target="repo-a", phase="scan"))
    path = history_path()
    with path.open("a", encoding="utf-8") as fh:
        fh.write("not valid json\n")
    save_result(ScanResult(target="repo-b", phase="scan"))

    entries = load_history()
    assert [e["target"] for e in entries] == ["repo-a", "repo-b"]
