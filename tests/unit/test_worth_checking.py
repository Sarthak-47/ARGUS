"""Suspicions get their own group: counted, listed below the known problems, never hidden."""

from __future__ import annotations

import pytest

from argus.cli import output
from argus.layers import worth_checking
from argus.models import Finding, ScanResult, Severity
from argus.report.exporters import to_html, to_json, to_markdown


def finding(title: str, severity=Severity.HIGH, **kw) -> Finding:
    return Finding(title=title, severity=severity, category="x", **kw)


KNOWN = finding("Known problem", Severity.MEDIUM, detector="rule:x", file="a.py", line=1)
UNSURE = finding("Unsure check", Severity.CRITICAL, detector="rule:x", file="b.py", line=2, confidence="low")


@pytest.mark.parametrize("f, expected", [
    (KNOWN, False),
    (UNSURE, True),
    (finding("Sign of a hole", detector="idorhunter", endpoint="GET /a"), True),
    (finding("Got in", detector="idorhunter", endpoint="GET /a", confirmed=True), False),
    (finding("Got in, unsure", detector="fuzzer", endpoint="GET /a", confirmed=True, confidence="low"), False),
    (finding("Read, then proven", detector="rule:x", file="a.py", confidence="low", metadata={"proven_by": "z"}), False),
])
def test_what_counts_as_a_suspicion(f, expected):
    assert worth_checking(f) is expected
    assert f.to_dict()["worth_checking"] is expected


def result(*findings: Finding) -> ScanResult:
    r = ScanResult(target="t", phase="scan")
    r.extend(list(findings))
    return r


def test_reports_list_them_below_and_count_them():
    r = result(UNSURE, KNOWN)
    md, html = to_markdown(r), to_html(r)
    assert md.index("Known problem") < md.index("## Worth checking (1)") < md.index("Unsure check")
    assert html.index("Known problem") < html.index("<h2>Worth checking</h2>") < html.index("Unsure check")
    assert "One problem turned up by reading and one more is worth checking." in html
    assert "Unsure check" in to_json(r)


def test_they_are_never_first_on_the_list_to_fix():
    assert "Fix first" not in to_html(result(UNSURE)) and "Top Risks" not in to_markdown(result(UNSURE))


def test_no_empty_group():
    assert "Worth checking" not in to_html(result(KNOWN)) + to_markdown(result(KNOWN))


def test_the_score_still_counts_them():
    assert result(KNOWN, UNSURE).risk_score > result(KNOWN).risk_score


def test_terminal_table_groups_them(capsys):
    with output.console.capture() as got:
        output.findings_table(result(UNSURE, KNOWN))
    text = got.get()
    assert text.index("Known") < text.index("Worth checking: 1") < text.index("Unsure")
