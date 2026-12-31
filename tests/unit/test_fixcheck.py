"""A change is tried on a private copy: does it close the hole, leave it open, or can't it be told?"""

from __future__ import annotations

import tempfile
from pathlib import Path

import pytest

from argus import fixcheck
from argus.fixcheck import check_change
from argus.models import Finding, Severity
from argus.scanner.api_routes import scan_api_routes
from argus.scanner.data_rules import scan_data_rules
from argus.scanner.rules_builtin import scan_rules

BAD = 'db.query("SELECT * FROM users WHERE id = " + id);\n'
GOOD = 'db.query("SELECT * FROM users WHERE id = $1", [id]);\n'


def put(root: Path, name: str, text: str) -> None:
    (root / name).parent.mkdir(parents=True, exist_ok=True)
    (root / name).write_text(text, encoding="utf-8")


def run(root: Path, f: Finding, after: str) -> dict:
    return check_change(root, f.file, (root / f.file).read_bytes(), after.encode(), f)


def test_closes_and_touches_nothing(tmp_path):
    put(tmp_path, "src/a.js", BAD)
    [f] = scan_rules(tmp_path)
    said = run(tmp_path, f, GOOD)
    assert (said["state"], said["label"]) == ("closes", "Closes the hole")
    assert (tmp_path / "src/a.js").read_text() == BAD
    assert not list(Path(tempfile.gettempdir()).glob("argus-check-*"))


def test_still_open(tmp_path):
    put(tmp_path, "a.js", BAD)
    [f] = scan_rules(tmp_path)
    assert run(tmp_path, f, "// safer now\n" + BAD)["state"] == "open"


def test_one_of_two_in_the_same_file(tmp_path):
    put(tmp_path, "a.js", BAD + BAD)
    f = scan_rules(tmp_path)[0]
    assert run(tmp_path, f, GOOD + BAD)["state"] == "closes"


def test_a_change_that_brings_a_new_problem_is_not_proven(tmp_path):
    put(tmp_path, "a.js", BAD)
    [f] = scan_rules(tmp_path)
    said = run(tmp_path, f, GOOD + "eval(id);\n")
    assert said["state"] == "unproven" and "eval" in said["text"]


@pytest.mark.parametrize("f", [
    Finding(title="IDOR", severity=Severity.HIGH, category="idor", detector="idorhunter", endpoint="GET /a"),
    Finding(title="Logic", severity=Severity.HIGH, category="logic", detector="llm-review", file="a.js", line=1),
    Finding(title="Gone", severity=Severity.HIGH, category="injection", detector="rule:js-eval", file="a.js", line=1),
])
def test_what_reading_cannot_settle(tmp_path, f):
    put(tmp_path, "a.js", BAD)
    assert check_change(tmp_path, "a.js", BAD.encode(), GOOD.encode(), f)["state"] == "unproven"


def test_a_check_that_fails_proves_nothing(tmp_path, monkeypatch):
    put(tmp_path, "a.js", BAD)
    [f] = scan_rules(tmp_path)

    def boom(_root):
        raise RuntimeError("x")

    monkeypatch.setattr(fixcheck, "_scanner", lambda _d: (boom, False))
    assert run(tmp_path, f, GOOD)["state"] == "unproven"


def test_a_file_outside_the_project_is_refused(tmp_path):
    f = Finding(title="x", severity=Severity.HIGH, category="injection", detector="rule:js-eval", file="../a.js", line=1)
    assert check_change(tmp_path, "../a.js", b"", b"", f)["state"] == "unproven"


def test_routes_are_judged_with_the_rest_of_the_project(tmp_path):
    own = "router.delete('/n/:id', requireAuth, async (req, res) => { await prisma.n.delete({ id: req.params.id, userId: req.user.id }); });\n"
    one = "router.delete('/n/:id', requireAuth, async (req, res) => { await prisma.n.delete({ id: req.params.id }); });\n"
    put(tmp_path, "ok.js", own)
    put(tmp_path, "a.js", one + one.replace("/n/", "/m/"))
    put(tmp_path, ".env", "KEY=1")
    [f] = scan_api_routes(tmp_path)
    half = run(tmp_path, f, own + one.replace("/n/", "/m/"))
    assert half["state"] == "open" and "1 of 2 routes" in half["text"]
    assert run(tmp_path, f, own + own.replace("/n/", "/m/"))["state"] == "closes"


def test_database_rules(tmp_path):
    a, b = "create table a (id int);\n", "create table b (id int);\n"
    put(tmp_path, "supabase/migrations/1.sql", a + b)
    f = next(x for x in scan_data_rules(tmp_path) if x.metadata["table"] == "public.a")
    assert run(tmp_path, f, a + "alter table a enable row level security;\n" + b)["state"] == "closes"
    assert run(tmp_path, f, a + b + "alter table b enable row level security;\n")["state"] == "open"


def test_a_secret_still_has_to_be_replaced(tmp_path):
    from argus.scanner.secrets import scan_secrets

    put(tmp_path, "a.js", 'const password = "' + "q8Zk2" * 5 + '";\n')
    f = scan_secrets(tmp_path)[0]
    said = run(tmp_path, f, "const password = process.env.PASSWORD;\n")
    assert said["state"] == "closes" and "Replace the key" in said["text"]


def test_a_followed_value_can_be_tried_on_a_copy(tmp_path):
    bad = '<?php\n$id = $_GET["id"];\nmysqli_query($db, "SELECT * FROM users WHERE id = " . $id);\n'
    good = '<?php\n$q = $db->prepare("SELECT * FROM users WHERE id = ?");\n'
    (tmp_path / "a.php").write_text(bad, encoding="utf-8")
    [f] = [x for x in scan_rules(tmp_path) if x.detector.startswith("follow:")]
    assert check_change(tmp_path, "a.php", bad.encode(), good.encode(), f)["state"] == "closes"
    assert check_change(tmp_path, "a.php", bad.encode(), bad.encode() + b"\n", f)["state"] == "open"
