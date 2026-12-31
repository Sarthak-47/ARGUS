"""A test offered for the user's project: it fails if a closed hole comes back, and it's saved only when asked."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from typer.testing import CliRunner

from argus import patch, prooftest
from argus.cli.main import app
from argus.models import Finding, ScanResult, Severity
from argus.patch import PatchError
from argus.prooftest import recheck
from argus.scanner.rules_builtin import scan_rules
from argus.state import save_result

BAD = 'db.query("SELECT * FROM users WHERE id = " + id);\n'
GOOD = 'db.query("SELECT * FROM users WHERE id = $1", [id]);\n'
PHP_BAD = '<?php\n$id = $_GET["id"];\nmysqli_query($db, "SELECT * FROM users WHERE id = " . $id);\n'
PHP_GOOD = '<?php\n$q = $db->prepare("SELECT * FROM users WHERE id = ?");\n'
VITEST = {"package.json": json.dumps({"devDependencies": {"vitest": "3"}})}


@pytest.fixture
def project(tmp_path, monkeypatch):
    """Scan a project with a hole in it, then change the file by hand."""
    monkeypatch.setenv("ARGUS_CONFIG_DIR", str(tmp_path / "home"))
    root = tmp_path / "repo"

    def make(files: dict[str, str], file: str = "src/a.js", old: str = BAD, new: str = GOOD) -> tuple[Path, Finding]:
        for name, text in {**files, file: old}.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_text(text, encoding="utf-8")
        result = ScanResult(target=str(root), phase="scan")
        result.findings = scan_rules(root)
        save_result(result)
        (root / file).write_text(new, encoding="utf-8")
        return root, result.findings[0]

    return make


def test_shown_first_and_saved_only_when_asked(project):
    root, f = project(VITEST)
    before = sorted(root.rglob("*"))
    t = prooftest.propose(f.id)
    assert sorted(root.rglob("*")) == before
    assert t["test"] == "tests/closed-sql-injection-a.test.js"
    assert '"recheck", "src/a.js"' in t["text"] and "last scan found this hole" in t["proof"]
    prooftest.save(f.id)
    assert (root / t["test"]).read_text(encoding="utf-8") == t["text"]
    with pytest.raises(PatchError, match="no test waiting"):
        prooftest.save(f.id)
    with pytest.raises(PatchError, match="already in your project"):
        prooftest.propose(f.id)


def test_not_offered_while_the_hole_is_open(project):
    _, f = project(VITEST, new="// safer now\n" + BAD)
    with pytest.raises(PatchError, match="still finds this"):
        prooftest.propose(f.id)


def test_others_of_the_same_kind_are_allowed_for(project):
    root, f = project(VITEST, old=BAD + BAD, new=GOOD + BAD)
    t = prooftest.propose(f.id)
    assert '"--allow", "1"' in t["text"] and "1 more of this kind is still in the file" in t["proof"]
    assert recheck(root, "src/a.js", f.detector, f.cwe, 1)[0] == 0
    (root / "src/a.js").write_text(BAD + BAD, encoding="utf-8")
    assert recheck(root, "src/a.js", f.detector, f.cwe, 1)[0] == 1


def test_never_over_a_file_that_is_there(project):
    root, f = project({**VITEST, "tests/closed-sql-injection-a.test.js": "mine"})
    t = prooftest.propose(f.id)
    assert t["test"] == "tests/closed-sql-injection-a-2.test.js"
    (root / t["test"]).write_text("mine too", encoding="utf-8")
    with pytest.raises(PatchError, match="there already"):
        prooftest.save(f.id)
    assert (root / t["test"]).read_text(encoding="utf-8") == "mine too"


def test_no_offer_without_a_test_setup_or_a_hole_reading_can_see(project):
    root, f = project({})
    with pytest.raises(PatchError, match="no test setup"):
        prooftest.propose(f.id)
    logic = Finding(title="Logic", severity=Severity.HIGH, category="logic", detector="llm-review", file="src/a.js", line=1, cwe="CWE-840")
    save_result(ScanResult(target=str(root), phase="scan", findings=[logic]))
    with pytest.raises(PatchError, match="by reading the code"):
        prooftest.propose(logic.id)


def saved_fix(root: Path, f: Finding) -> None:
    """What `argus fix --finding … --apply` leaves behind."""
    path = root / "src/a.js"
    patch._backup().write_bytes(BAD.encode())
    path.write_bytes(GOOD.encode())
    patch._store({"finding": f.id, "file": "src/a.js", "path": str(path), "was": patch._sha(BAD.encode()),
                  "now": patch._sha(GOOD.encode()), "saved": True})


def test_proved_on_the_old_code_and_gone_with_undo(project):
    root, f = project(VITEST)
    saved_fix(root, f)
    t = prooftest.propose(f.id)
    assert t["proof"] == "It fails on your old code and passes on the new."
    prooftest.save(f.id)
    assert patch.undo()["test_removed"] == t["test"]
    assert not (root / t["test"]).exists() and (root / "src/a.js").read_text() == BAD


def test_undo_keeps_a_test_someone_changed(project):
    root, f = project(VITEST)
    saved_fix(root, f)
    path = root / prooftest.propose(f.id)["test"]
    prooftest.save(f.id)
    path.write_text("changed", encoding="utf-8")
    assert patch.undo()["test_removed"] is None and path.read_text() == "changed"


def test_an_attack_finding_counts_what_reading_sees_at_its_line(project):
    root, f = project(VITEST)
    proven = Finding(title="SQL injection", severity=Severity.CRITICAL, category="injection", detector="sqlhunter", cwe=f.cwe,
                     endpoint="GET /a", confirmed=True, metadata={"source": {"file": "src/a.js", "line": 1}})
    save_result(ScanResult(target=str(root), phase="audit", findings=[proven, f]))
    assert '"--check", "rule"' in prooftest.propose(proven.id)["text"]


def test_recheck_says_what_it_found(tmp_path):
    (tmp_path / "a.js").write_text(BAD, encoding="utf-8")
    code, said = recheck(tmp_path, "a.js", "rule:js-sql-concat", "CWE-89")
    assert code == 1 and "a.js:1" in said
    assert recheck(tmp_path, "gone.js", "rule:js-sql-concat")[0] == 2
    assert recheck(tmp_path, "../a.js", "rule:js-sql-concat")[0] == 2
    assert recheck(tmp_path, "a.js", "no-such-check")[0] == 2
    (tmp_path / "a.js").write_text(GOOD, encoding="utf-8")
    assert recheck(tmp_path, "a.js", "rule:js-sql-concat", "CWE-89")[0] == 0


def test_commands(project):
    root, f = project(VITEST)
    run = CliRunner().invoke
    shown = json.loads(run(app, ["fix", "--finding", f.id, "--test", "--json"]).stdout)
    assert not shown["saved"] and not (root / shown["test"]).exists()
    assert "Nothing is saved yet" in run(app, ["fix", "--finding", f.id, "--test"]).output
    assert run(app, ["fix", "--finding", f.id, "--test", "--apply"]).exit_code == 0
    assert (root / shown["test"]).is_file()
    args = ["recheck", "src/a.js", "--check", f.detector, "--root", str(root)]
    assert run(app, args).exit_code == 0
    (root / "src/a.js").write_text(BAD, encoding="utf-8")
    back = run(app, args)
    assert back.exit_code == 1 and "This hole is back" in back.output


def pkg(**more: object) -> dict[str, str]:
    return {"package.json": json.dumps(more)}


@pytest.mark.parametrize("files, file, test, run", [
    ({"requirements.txt": "flask"}, "a.py", "tests/test_closed_x.py", "python -m unittest tests/test_closed_x.py"),
    ({"requirements.txt": "pytest"}, "a.py", "tests/test_closed_x.py", "pytest tests/test_closed_x.py"),
    ({"pyproject.toml": 'testpaths = ["checks"]', "checks/conftest.py": ""}, "a.py", "checks/test_closed_x.py", "pytest"),
    (pkg(), "a.js", "tests/closed-x.test.mjs", "node --test"),
    (pkg(devDependencies={"jest": "29"}), "a.ts", "tests/closed-x.test.js", "npx jest"),
    (pkg(devDependencies={"mocha": "11"}), "a.js", "test/closed-x.cjs", "npx mocha"),
    ({"web/package.json": "{}", "requirements.txt": ""}, "web/src/a.js", "web/tests/closed-x.test.mjs", "node --test tests/"),
    ({"composer.json": "phpunit/phpunit", "tests/Unit/x": ""}, "a.php", "tests/Unit/ClosedXTest.php", "vendor/bin/phpunit"),
    ({"pom.xml": "spring-boot-starter-test"}, "src/main/java/A.java", "src/test/java/ClosedXTest.java", "mvn test -Dtest=ClosedXTest"),
    ({"build.gradle": "junit:junit:4.13"}, "A.java", "src/test/java/ClosedXTest.java", "gradle test --tests ClosedXTest"),
    ({"Gemfile": "gem 'rspec-rails'"}, "a.rb", "spec/closed_x_spec.rb", "bundle exec rspec"),
    ({"Gemfile": "gem 'rails'"}, "a.rb", "test/closed_x_test.rb", "ruby test/"),
    ({"package.json": "{}"}, "rules.sql", "tests/closed-x.test.mjs", "node --test"),
])
def test_written_the_way_the_project_tests(tmp_path, files, file, test, run):
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text, encoding="utf-8")
    home = prooftest._home(tmp_path, file)
    path = home.base / home.folder / home.name.format(snake="x", dash="x", Camel="X")
    assert path.relative_to(tmp_path).as_posix() == test
    assert home.run.format(path=path.relative_to(home.base).as_posix(), name=path.stem).startswith(run)


# PHPUnit isn't on every machine, so the PHP test runs against the four calls it makes.
PHPUNIT = r"""<?php
namespace PHPUnit\Framework {
  class TestCase {
    function markTestSkipped($why) { echo $why; exit(0); }
    function assertSame($want, $got, $said) { if ($want !== $got) { echo $said; exit(1); } }
  }
}
namespace { require $argv[1]; (new ClosedSqlInjectionATest())->testThisHoleStaysClosed(); echo 'ok'; }
"""
ROUTES = "class A\n  def show\n    User.where({})\n  end\nend\n"
RUNNERS = {
    "python": ({"requirements.txt": ""}, "a.py", ('def go(c, x):\n    c.execute("SELECT * FROM u WHERE id = " + x)\n',
                                                 'def go(c, x):\n    c.execute("SELECT * FROM u WHERE id = ?", (x,))\n'), [sys.executable]),
    "node": (pkg(), "a.js", (BAD, GOOD), ["node", "--test"]),
    "php": ({"composer.json": "phpunit/phpunit", "stub.php": PHPUNIT}, "a.php", (PHP_BAD, PHP_GOOD), ["php", "stub.php"]),
    "ruby": ({"Gemfile": "gem 'rails'"}, "a.rb", (ROUTES.format('"id = #{params[:id]}"'), ROUTES.format("id: params[:id]")), ["ruby"]),
}


@pytest.mark.parametrize("name", RUNNERS)
def test_really_fails_when_the_hole_is_back(project, monkeypatch, name):
    files, file, (old, new), cmd = RUNNERS[name]
    here = str(Path(sys.executable).parent)
    if not shutil.which(cmd[0]) or not shutil.which("argus", path=here + os.pathsep + os.environ["PATH"]):
        pytest.skip(f"no {cmd[0]} or argus here")
    monkeypatch.setenv("PATH", here + os.pathsep + os.environ["PATH"])
    root, f = project(files, file, old, new)
    t = prooftest.propose(f.id)
    prooftest.save(f.id)
    args = [*cmd, "-m", "unittest", t["test"]] if name == "python" else [*cmd, t["test"]]

    def go() -> subprocess.CompletedProcess:
        return subprocess.run(args, cwd=root, capture_output=True, encoding="utf-8", timeout=120)

    closed = go()
    assert closed.returncode == 0, closed.stdout + closed.stderr
    assert "not installed here" not in closed.stdout + closed.stderr
    (root / file).write_text(old, encoding="utf-8")
    back = go()
    assert back.returncode != 0 and "This hole is back" in back.stdout + back.stderr
