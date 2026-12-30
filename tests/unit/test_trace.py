"""Tracing a proven attack back to the code that let it in."""

from __future__ import annotations

import pytest

from argus.models import Finding, Severity
from argus.trace import apply_trace, index_routes, match_route, trace

FLASK = (
    "from flask import Flask\n"
    "app = Flask(__name__)\n"
    "@app.route('/api/users')\n"
    "def users():\n"
    "    cur.execute('SELECT ' + q)\n"
    "@app.post('/api/orders/<int:oid>')\n"
    "def order(oid):\n"
    "    return get(oid)\n"
)


def _live(endpoint, cwe="CWE-89", confirmed=True):
    return Finding(title="live", severity=Severity.HIGH, detector="injector:x",
                   endpoint=endpoint, cwe=cwe, confirmed=confirmed)


def _static(file, line, cwe="CWE-89"):
    return Finding(title="static", severity=Severity.HIGH, detector="rule:x",
                   file=file, line=line, cwe=cwe)


@pytest.fixture
def routes(tmp_path):
    (tmp_path / "app.py").write_text(FLASK, encoding="utf-8")
    return index_routes(tmp_path)


def test_traces_to_the_line_the_scan_flagged(routes):
    live, flagged = _live("GET http://h:1/api/users?q=1"), _static("app.py", 5)
    src = apply_trace(live, routes, [flagged, _static("other.py", 2)])
    assert (src["file"], src["line"], src["how"]) == ("app.py", 5, "flagged")
    assert flagged.metadata["proven_by"] == live.id


def test_falls_back_to_the_handler(routes):
    src = trace(_live("POST http://h/api/orders/12", "CWE-639"), routes, [])
    assert (src["line"], src["how"], src["route"]) == (6, "handler", "/api/orders/<int:oid>")


def test_method_must_match(routes):
    assert match_route("GET http://h/api/orders/12", routes) is None


def test_no_match_is_no_trace(routes):
    assert trace(_live("GET http://h/nope"), routes, []) is None
    assert trace(_live("GET http://h/"), routes, []) is None


def test_two_candidates_are_not_guessed_between(routes):
    two = [_static("a.py", 1), _static("b.py", 2)]
    assert trace(_live("GET http://h/nope"), routes, two) is None
    assert trace(_live("GET http://h/nope"), routes, two[:1])["how"] == "only-match"


def test_unproven_and_server_wide_findings_are_not_traced(routes):
    assert trace(_live("GET http://h/api/users", confirmed=False), routes, []) is None
    # A missing header is set for the whole server, not by one handler.
    assert trace(_live("GET http://h/api/users", "CWE-693"), routes, []) is None


@pytest.mark.parametrize("name,code,endpoint,line", [
    ("server.js", "const x=1\napp.get('/a/:id', (req,res)=>{})\n", "GET http://h/a/9", 2),
    ("urls.py", "urlpatterns=[\n path('shop/<int:pk>/', v),\n]\n", "GET http://h/shop/4", 2),
    ("main.go", 'package m\nfunc x(){ http.HandleFunc("/ping", p) }\n', "GET http://h/ping", 2),
    ("A.java", 'class A {\n @GetMapping("/items/{id}")\n}\n', "GET http://h/items/3", 2),
    ("app/api/cart/[id]/route.ts", "export async function GET(){}\n", "GET http://h/api/cart/5", 1),
    ("download.php", "<?php readfile($_GET['f']);\n", "GET http://h/download.php?f=x", 1),
])
def test_other_frameworks(tmp_path, name, code, endpoint, line):
    f = tmp_path / name
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(code, encoding="utf-8")
    hit = match_route(endpoint, index_routes(tmp_path))
    assert hit and (hit.file, hit.line) == (name, line)
