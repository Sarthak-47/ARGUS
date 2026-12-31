"""Tests for the benchmark suite (argus/benchmark.py).

The scoring logic is pure and fully tested here. The `argus_demo` case is also
exercised end-to-end (it needs no Docker — DemoServer is an in-process stdlib
HTTP server), locking in that the harness, the demo target, and the curated
ground truth all actually agree with each other.
"""

from __future__ import annotations

from argus.benchmark import CASES, GroundTruthEntry, render_markdown, run_case, score
from argus.models import Finding, Severity


def _f(**kw) -> Finding:
    base = dict(title="X", severity=Severity.HIGH, category="c", detector="d")
    base.update(kw)
    return Finding(**base)


# ----- GroundTruthEntry.matches -----

def test_matches_on_category():
    e = GroundTruthEntry("x", category="injection")
    assert e.matches(_f(category="injection"))
    assert not e.matches(_f(category="xss"))


def test_matches_on_detector_prefix():
    e = GroundTruthEntry("x", detector_prefix="authbreaker")
    assert e.matches(_f(detector="authbreaker:jwt-none"))
    assert not e.matches(_f(detector="idorhunter"))


def test_matches_on_cwe():
    e = GroundTruthEntry("x", cwe="CWE-89")
    assert e.matches(_f(cwe="CWE-89"))
    assert not e.matches(_f(cwe="CWE-79"))
    assert not e.matches(_f(cwe=None))


def test_matches_on_title_contains_case_insensitive():
    e = GroundTruthEntry("x", title_contains="sql injection")
    assert e.matches(_f(title="Possible SQL Injection (string-built)"))
    assert not e.matches(_f(title="XSS"))


def test_matches_requires_all_given_criteria():
    e = GroundTruthEntry("x", category="injection", cwe="CWE-89")
    assert e.matches(_f(category="injection", cwe="CWE-89"))
    assert not e.matches(_f(category="injection", cwe="CWE-79"))  # category ok, cwe wrong


def test_matches_with_no_criteria_matches_anything():
    e = GroundTruthEntry("x")
    assert e.matches(_f())


# ----- score() -----

def test_score_all_detected():
    gt = [GroundTruthEntry("sqli", cwe="CWE-89"), GroundTruthEntry("xss", cwe="CWE-79")]
    findings = [_f(cwe="CWE-89"), _f(cwe="CWE-79")]
    detected, missed, unmatched = score(findings, gt)
    assert set(detected) == {"sqli", "xss"}
    assert missed == []
    assert unmatched == 0


def test_score_partial_detection():
    gt = [GroundTruthEntry("sqli", cwe="CWE-89"), GroundTruthEntry("ssrf", cwe="CWE-918")]
    findings = [_f(cwe="CWE-89")]
    detected, missed, unmatched = score(findings, gt)
    assert detected == ["sqli"]
    assert missed == ["ssrf"]
    assert unmatched == 0


def test_score_each_ground_truth_entry_consumed_at_most_once():
    # Two identical findings must not double-satisfy one ground-truth entry,
    # nor let one ground-truth entry "eat" the finding meant for another.
    gt = [GroundTruthEntry("a", cwe="CWE-89"), GroundTruthEntry("b", cwe="CWE-89")]
    findings = [_f(cwe="CWE-89")]  # only one real finding
    detected, missed, unmatched = score(findings, gt)
    assert len(detected) == 1
    assert len(missed) == 1
    assert unmatched == 0


def test_score_extra_findings_are_unmatched_not_penalized_as_missed():
    gt = [GroundTruthEntry("sqli", cwe="CWE-89")]
    findings = [_f(cwe="CWE-89"), _f(cwe="CWE-79"), _f(cwe="CWE-22")]
    detected, missed, unmatched = score(findings, gt)
    assert detected == ["sqli"]
    assert missed == []
    assert unmatched == 2


def test_score_empty_ground_truth():
    detected, missed, unmatched = score([_f()], [])
    assert detected == []
    assert missed == []
    assert unmatched == 1


# ----- BenchmarkResult -----

def test_detection_rate_and_unmatched_rate():
    from argus.benchmark import BenchmarkResult

    r = BenchmarkResult(case="x", total_findings=10, ground_truth_count=4,
                        detected=["a", "b", "c"], missed=["d"], unmatched_findings=6)
    assert r.detection_rate == 0.75
    assert r.unmatched_rate == 0.6


def test_detection_rate_zero_ground_truth_is_zero_not_error():
    from argus.benchmark import BenchmarkResult

    r = BenchmarkResult(case="x", total_findings=0, ground_truth_count=0)
    assert r.detection_rate == 0.0
    assert r.unmatched_rate == 0.0


def test_to_dict_roundtrips_key_fields():
    from argus.benchmark import BenchmarkResult

    r = BenchmarkResult(case="x", total_findings=5, ground_truth_count=2,
                        detected=["a", "b"], duration_s=1.234)
    d = r.to_dict()
    assert d["case"] == "x"
    assert d["detection_rate"] == 1.0
    assert d["duration_s"] == 1.2


# ----- render_markdown -----

def test_render_markdown_includes_case_and_rate():
    from argus.benchmark import BenchmarkResult

    r = BenchmarkResult(case="demo", total_findings=3, ground_truth_count=2, detected=["a", "b"])
    md = render_markdown([r])
    assert "demo" in md
    assert "100%" in md


def test_render_markdown_shows_error_row():
    from argus.benchmark import BenchmarkResult

    r = BenchmarkResult(case="broken", total_findings=0, ground_truth_count=1,
                        missed=["x"], error="Docker isn't reachable")
    md = render_markdown([r])
    assert "broken" in md
    assert "error" in md.lower()


# ----- end-to-end: the local case actually runs and detects everything it claims -----

def test_argus_demo_case_registered():
    assert "argus_demo" in CASES
    assert CASES["argus_demo"].kind == "local"
    assert len(CASES["argus_demo"].ground_truth) > 5


def test_argus_demo_case_runs_end_to_end_with_full_detection():
    # This needs no Docker/network -- DemoServer is an in-process stdlib server.
    # Locks in that the harness, the bundled target, and the curated ground
    # truth all actually agree (this test would have caught the SQLi-pattern
    # mismatch bug found and fixed during this feature's development).
    result = run_case(CASES["argus_demo"])
    assert result.error is None
    assert result.detection_rate == 1.0, f"missed: {result.missed}"
    assert result.total_findings > 0


def test_clean_spa_case_registered():
    assert "clean_spa" in CASES
    assert CASES["clean_spa"].kind == "clean"
    assert CASES["clean_spa"].ground_truth == []


def test_is_clean_target_true_only_for_zero_ground_truth():
    from argus.benchmark import BenchmarkResult

    assert BenchmarkResult(case="x", total_findings=0, ground_truth_count=0).is_clean_target
    assert not BenchmarkResult(case="x", total_findings=0, ground_truth_count=1).is_clean_target


def test_clean_spa_case_runs_end_to_end_with_zero_findings():
    # Regression test for the exact bug class fixed in v1.2.12: path-probing
    # agents manufacturing fake findings against a site that serves the same
    # 200 body for every route. This is the one benchmark case where the
    # correct, only acceptable result is zero findings.
    result = run_case(CASES["clean_spa"])
    assert result.error is None
    assert result.total_findings == 0, (
        f"false positives against a known-clean target: {result.total_findings} finding(s)"
    )


def test_render_markdown_shows_clean_target_row_distinctly():
    from argus.benchmark import BenchmarkResult

    clean = BenchmarkResult(case="clean_spa", total_findings=0, ground_truth_count=0)
    md = render_markdown([clean])
    assert "clean target" in md
    assert "0 false positives" in md


def test_docker_cases_registered_with_images():
    for name in ("juice_shop", "dvwa", "vampi"):
        case = CASES[name]
        assert case.kind == "docker"
        assert case.image
        assert case.container_port
        assert len(case.ground_truth) > 0


def test_dvwa_case_has_setup_and_auth_wired():
    dvwa = CASES["dvwa"]
    assert dvwa.setup_path == "/setup.php"
    assert dvwa.auth_login_path == "/login.php"
    assert dvwa.auth_data.get("username") == "admin"
    assert dvwa.auth_csrf_field == "user_token"


def test_run_setup_swallows_errors(monkeypatch):
    import httpx

    from argus.benchmark import _run_setup

    class FailingClient:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, *a, **kw):
            raise httpx.ConnectError("nope")

        def post(self, *a, **kw):
            raise httpx.ConnectError("nope")

    monkeypatch.setattr(httpx, "Client", lambda **kw: FailingClient())
    _run_setup("http://nope", "/setup.php", {"x": "y"}, attempts=1)  # must not raise, no sleep


def test_run_setup_retries_until_db_creation_verified(monkeypatch):
    import httpx

    from argus.benchmark import _run_setup

    posts = {"n": 0}

    class Resp:
        def __init__(self, text, url):
            self.text = text
            self.url = url

    class FlakyClient:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, *a, **kw):
            # The verify GET reports success only after the DB has been created.
            if posts["n"] >= 2:
                return Resp("Database has been created.", "http://x/setup.php")
            return Resp("<form>Setup DVWA — create database</form>", "http://x/setup.php")

        def post(self, *a, **kw):
            posts["n"] += 1
            return Resp("", "http://x/setup.php")

    monkeypatch.setattr(httpx, "Client", lambda **kw: FlakyClient())
    monkeypatch.setattr("time.sleep", lambda s: None)  # don't actually wait in tests
    _run_setup("http://x", "/setup.php", {"x": "y"}, attempts=4)
    assert posts["n"] == 2  # kept trying until the verify GET confirmed creation


def test_docker_target_wires_csrf_aware_auth(monkeypatch):
    """The full _run_docker_target flow, with Docker and the network mocked:
    proves setup runs, an AuthConfig is built with the right params, and it's
    passed into run_attack_sync -- without needing a real DVWA container."""
    from argus.benchmark import CASES, _run_docker_target

    setup_calls = []
    attack_calls = []

    class FakeContainer:
        def remove(self, force=True):
            pass

    class FakeContainers:
        def run(self, *a, **kw):
            return FakeContainer()

    class FakeClient:
        containers = FakeContainers()

    monkeypatch.setattr("docker.from_env", lambda: FakeClient())
    monkeypatch.setattr("argus.sandbox.docker_manager._wait_until_reachable", lambda url, timeout: True)
    monkeypatch.setattr(
        "argus.benchmark._run_setup",
        lambda base, path, data, csrf_field=None: setup_calls.append((path, data, csrf_field)),
    )

    def fake_attack_sync(base_url, use_callback=False, auth=None, identity_b=None):
        attack_calls.append((auth, identity_b))
        return [], [], []

    monkeypatch.setattr("argus.llm.orchestrator.run_attack_sync", fake_attack_sync)

    _run_docker_target(CASES["dvwa"])

    assert setup_calls and setup_calls[0][0] == "/setup.php"
    assert setup_calls[0][2] == "user_token"  # setup CSRF token is wired through
    assert len(attack_calls) == 1
    auth, _identity_b = attack_calls[0]
    assert auth is not None
    assert auth.login_url.endswith("/login.php")
    assert auth.csrf_field == "user_token"
    assert auth.login_data["username"] == "admin"


def test_vampi_case_wires_jwt_login_and_second_identity(monkeypatch):
    """VAmPI is a JWT API: primary identity logs in via JSON and extracts a
    bearer token; a second identity (name2) is built for BOLA testing."""
    from argus.benchmark import CASES, _run_docker_target

    attack_calls = []

    class FakeContainer:
        def remove(self, force=True):
            pass

    class FakeClient:
        class containers:
            @staticmethod
            def run(*a, **kw):
                return FakeContainer()

    monkeypatch.setattr("docker.from_env", lambda: FakeClient())
    monkeypatch.setattr("argus.sandbox.docker_manager._wait_until_reachable", lambda url, timeout: True)
    monkeypatch.setattr("argus.benchmark._run_setup", lambda *a, **k: None)

    def fake_attack_sync(base_url, use_callback=False, auth=None, identity_b=None):
        attack_calls.append((auth, identity_b))
        return [], [], []

    monkeypatch.setattr("argus.llm.orchestrator.run_attack_sync", fake_attack_sync)

    _run_docker_target(CASES["vampi"])

    auth, identity_b = attack_calls[0]
    assert auth.login_json is True
    assert auth.token_json_path == "auth_token"
    assert auth.login_data["username"] == "name1"
    assert identity_b is not None
    assert identity_b.login_data["username"] == "name2"


# ----- fairer questions, and the cases that only read code -----

def test_matches_on_place_and_on_several_weaknesses():
    e = GroundTruthEntry("x", cwe=("CWE-89", "CWE-943"), file="app/users.js")
    assert e.matches(_f(cwe="CWE-943", file="src/app/users.js"))
    assert not e.matches(_f(cwe="CWE-943", file="src/app/other.js"))
    assert not e.matches(_f(cwe="CWE-79", file="src/app/users.js"))
    book = GroundTruthEntry("x", detector_prefix=("authztester:bola", "idorhunter"), endpoint_contains="/books/")
    assert book.matches(_f(detector="idorhunter", endpoint="GET http://t/books/v1/a"))
    assert not book.matches(_f(detector="idorhunter", endpoint="GET http://t/users/1"))


def test_a_second_sql_finding_does_not_earn_the_command_injection_point():
    sql = _f(category="injection", cwe="CWE-89", detector="injector:sqli-error")
    command = [e for e in CASES["dvwa"].ground_truth if "ommand" in e.description]
    assert command and not any(e.matches(sql) for e in command)


def test_report_says_what_earned_each_point():
    earned: dict[str, str] = {}
    score([_f(title="SQL injection", cwe="CWE-89", file="a.js", line=3)], [GroundTruthEntry("sqli", cwe="CWE-89")], earned)
    assert earned == {"sqli": "SQL injection (a.js:3)"}


def test_read_cases_are_pinned_to_one_commit():
    read = [c for c in CASES.values() if c.kind == "read"]
    assert len(read) >= 4
    assert all(c.repo and c.commit and len(c.commit) == 40 and int(c.commit, 16) for c in read)


def test_read_case_scores_what_the_code_shows(monkeypatch):
    import argus.benchmark as bench

    def fake_fetch(repo, commit, dest):
        (dest / "config.py").write_text("app.config['SECRET_KEY'] = 'random'\n", encoding="utf-8")

    monkeypatch.setattr(bench, "fetch_commit", fake_fetch)
    result = run_case(CASES["vampi_code"])
    assert result.error is None
    assert result.detected == ["Token key is a short word in the code"]
    assert result.stated >= 1


def test_read_case_reports_a_failed_download_instead_of_a_score(monkeypatch):
    import argus.benchmark as bench

    def no_network(repo, commit, dest):
        raise OSError("no network")

    monkeypatch.setattr(bench, "fetch_commit", no_network)
    assert run_case(CASES["vampi_code"]).error


def test_clean_project_that_only_leaves_something_to_check_is_not_called_a_failure():
    from argus.benchmark import BenchmarkResult

    r = BenchmarkResult(case="clean_express_code", total_findings=1, ground_truth_count=0, stated=0)
    assert "1 worth checking, 0 stated as problems ✓" in render_markdown([r])
    r.stated = 1
    assert "1 false positive(s), 1 stated as problems ✗" in render_markdown([r])


def test_a_neighbouring_problem_does_not_earn_the_point():
    from argus.benchmark import CASES

    cases = {c.name: c for c in (CASES.values() if isinstance(CASES, dict) else CASES)}
    wrong = [
        ("argus_demo", "JWT signed", _f(detector="authbreaker:cookie-flags")),
        ("juice_shop", "JWT/session", _f(detector="authbreaker:cookie-flags")),
        ("dvwa", "CSRF", _f(detector="csrfhunter:clickjacking")),
        ("vampi", "SQL injection", _f(detector="injector:sqli-error", endpoint="GET http://x/createdb")),
    ]
    for case, question, finding in wrong:
        entry = next(e for e in cases[case].ground_truth if e.description.startswith(question))
        assert not entry.matches(finding), (case, question)


def _routes(*names):
    return _f(cwe="CWE-639", file="routers/server.ts", metadata={"routes": list(names)})


def test_a_hole_that_names_its_address_needs_that_address():
    hole = GroundTruthEntry("remove", cwe="CWE-639", route="remove")
    assert hole.matches(_routes("QUERY server.one", "MUTATION server.remove"))
    assert not hole.matches(_routes("MUTATION server.bulkremove"))
    assert not hole.matches(_f(cwe="CWE-639"))
    full = GroundTruthEntry("photo", route="DELETE /users/:id/photo")
    assert full.matches(_routes("DELETE /users/:id/photo"))
    assert not full.matches(_routes("GET /users/:id/photo"))


def test_one_finding_earns_one_point_per_address_it_lists():
    asked = [GroundTruthEntry("read", route="one"), GroundTruthEntry("remove", route="remove"),
             GroundTruthEntry("remove again", route="remove"), GroundTruthEntry("anything", cwe="CWE-639")]
    detected, missed, unmatched = score([_routes("QUERY server.one", "MUTATION server.remove")], asked)
    assert (detected, missed, unmatched) == (["read", "remove"], ["remove again", "anything"], 0)


def test_read_score_does_not_depend_on_the_order_of_folders(tmp_path, monkeypatch):
    import os

    import argus.benchmark as bench

    for name in ("a", "b", "c"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "config.py").write_text("DEBUG = True\nSECRET_KEY = 'random'\n", encoding="utf-8")
    walk = os.walk

    def backwards(top, *args, **kwargs):
        for path, folders, files in walk(top, *args, **kwargs):
            folders.sort(reverse=True)
            yield path, folders, files
    usual = [(f.detector, f.file, f.line) for f in bench.read_code(tmp_path)]
    monkeypatch.setattr(os, "walk", backwards)
    assert len(usual) >= 3
    assert [(f.detector, f.file, f.line) for f in bench.read_code(tmp_path)] == usual
