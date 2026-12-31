"""One finding, one change: what is shown is what is saved, and it can be undone."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from argus import patch, state
from argus.cli.main import app
from argus.fix import apply_fixes
from argus.llm.provider import LLMError, LLMResult
from argus.llm.reasoning import FixResult
from argus.models import Finding, ScanResult, Severity

SRC = (
    "import os\n"
    "API = \"abcd1234efgh\"\n"
    "\n"
    "def greet(name):\n"
    "    template = '<h1>' + name\n"
    "    return render_template_string(template)\n"
    "\n"
    "def other():\n"
    "    return 1\n"
)
GOOD = {
    "can_fix": True, "first_line": 5, "last_line": 6,
    "current": "    template = '<h1>' + name\n    return render_template_string(template)",
    "replacement": "    return render_template_string('<h1>{{ name }}', name=name)",
    "explanation": "Passes the name in as data.",
}


class Model:
    name, model = "fake", "fake-1"

    def __init__(self, *answers):
        self.answers, self.asked = list(answers), []

    def complete(self, system, user, json_mode=False):
        self.asked.append(user)
        a = self.answers.pop(0)
        if isinstance(a, Exception):
            raise a
        return LLMResult(text=a if isinstance(a, str) else json.dumps(a), provider="fake", model="fake-1")


@pytest.fixture
def repo(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_CONFIG_DIR", str(tmp_path / "home"))
    root = tmp_path / "repo"
    root.mkdir()
    (root / "app.py").write_bytes(SRC.encode())
    result = ScanResult(target=str(root), phase="audit")
    proven = Finding(title="SSTI", severity=Severity.CRITICAL, category="ssti", detector="x", endpoint="GET /greet",
                     confirmed=True, metadata={"source": {"file": "app.py", "line": 6}})
    secret = Finding(title="Secret", severity=Severity.HIGH, category="secret", detector="secrets", file="app.py", line=2)
    remote = Finding(title="Header", severity=Severity.LOW, category="headers", detector="x", endpoint="/")
    for f in (proven, secret, remote):
        result.findings.append(f)
    state.save_result(result)
    return root, proven.id, secret.id, remote.id


def test_propose_shows_the_change_and_touches_nothing(repo):
    root, fid, *_ = repo
    p = patch.propose(fid, Model(GOOD))
    assert (p["file"], p["line"]) == ("app.py", 5)
    assert p["before"] == SRC.split("\n")[4:6] and p["after"] == [GOOD["replacement"]]
    assert "+    return render_template_string('<h1>{{ name }}', name=name)" in p["diff"]
    assert (root / "app.py").read_bytes() == SRC.encode()


@pytest.mark.parametrize("eol", ["\n", "\r\n"])
def test_save_then_undo_restores_every_byte(repo, eol):
    root, fid, *_ = repo
    raw = SRC.replace("\n", eol).encode()
    (root / "app.py").write_bytes(raw)
    patch.propose(fid, Model(GOOD))
    patch.save(fid)
    want = (SRC.replace(GOOD["current"], GOOD["replacement"])).replace("\n", eol).encode()
    assert (root / "app.py").read_bytes() == want
    patch.undo()
    assert (root / "app.py").read_bytes() == raw
    patch.save(fid)  # the same change can be saved again after an undo
    assert (root / "app.py").read_bytes() == want


def test_the_answer_says_whether_it_closes_the_hole(repo):
    root = repo[0] if isinstance(repo, tuple) else repo
    assert root is not None
    result = state.load_result()
    read = Finding(title="SSTI", severity=Severity.HIGH, category="injection", detector="rule:py-ssti-render-string",
                   file="app.py", line=6)
    result.findings.append(read)
    state.save_result(result)
    good = patch.propose(read.id, Model(GOOD))["check"]
    assert (good["state"], good["label"]) == ("closes", "Closes the hole")
    same = {**GOOD, "replacement": "    template = '<h2>' + name\n    return render_template_string(template)"}
    assert patch.propose(read.id, Model(same))["check"]["state"] == "open"
    proven = next(f for f in result.findings if f.confirmed)
    assert patch.propose(proven.id, Model(GOOD))["check"]["label"] == "Not proven"
    assert patch.save(proven.id)["check"]["state"] == "unproven"


def test_save_needs_a_shown_change_for_that_finding(repo):
    _, fid, secret, _ = repo
    with pytest.raises(patch.PatchError, match="Write one first"):
        patch.save(fid)
    patch.propose(fid, Model(GOOD))
    with pytest.raises(patch.PatchError, match="Write one first"):
        patch.save(secret)


def test_save_and_undo_refuse_a_file_that_changed_in_between(repo):
    root, fid, *_ = repo
    patch.propose(fid, Model(GOOD))
    (root / "app.py").write_bytes((SRC + "x = 1\n").encode())
    with pytest.raises(patch.PatchError, match="changed since"):
        patch.save(fid)
    (root / "app.py").write_bytes(SRC.encode())
    patch.save(fid)
    edited = (root / "app.py").read_bytes() + b"y = 2\n"
    (root / "app.py").write_bytes(edited)
    with pytest.raises(patch.PatchError, match="changed after"):
        patch.undo()
    assert (root / "app.py").read_bytes() == edited


def test_wrong_line_numbers_are_corrected_by_the_quoted_text(repo):
    _, fid, *_ = repo
    p = patch.propose(fid, Model({**GOOD, "first_line": 3, "last_line": 4}))
    assert p["line"] == 5


@pytest.mark.parametrize("bad", [
    "no json here",
    {**GOOD, "current": "something else"},
    {**GOOD, "current": "", "first_line": 900, "last_line": 901},
    {**GOOD, "replacement": "    return render_template_string("},  # would not parse
    {**GOOD, "replacement": GOOD["current"]},
])
def test_a_bad_answer_is_sent_back_once_then_given_up_on(repo, bad):
    root, fid, *_ = repo
    m = Model(bad, GOOD)
    assert patch.propose(fid, m)["line"] == 5
    assert "could not be used" in m.asked[1]
    with pytest.raises(patch.PatchError, match="does not fit"):
        patch.propose(fid, Model(bad, bad))
    assert (root / "app.py").read_bytes() == SRC.encode()


def test_a_lost_indent_is_put_back(repo):
    _, fid, *_ = repo
    p = patch.propose(fid, Model({**GOOD, "replacement": "x = escape(name)\nreturn x"}))
    assert p["after"] == ["    x = escape(name)", "    return x"]


def test_secrets_never_reach_the_model(repo):
    _, fid, secret, _ = repo
    m = Model(GOOD)
    patch.propose(fid, m)
    assert "abcd1234efgh" not in m.asked[0] and "***hidden***" in m.asked[0]
    m = Model({"can_fix": True, "first_line": 2, "last_line": 2, "current": 'API = "***hidden***"',
               "replacement": 'API = os.environ["API"]', "explanation": ""})
    assert patch.propose(secret, m)["before"] == ['API = "abcd1234efgh"']
    # A hidden value it only copied along goes back to what it was.
    m = Model({"can_fix": True, "first_line": 1, "last_line": 2, "current": "",
               "replacement": 'import os, html\nAPI = "***hidden***"', "explanation": ""})
    assert patch.propose(secret, m)["after"] == ["import os, html", 'API = "abcd1234efgh"']


def test_reasons_are_plain(repo, tmp_path):
    root, fid, _, remote = repo
    with pytest.raises(patch.PatchError, match="does not know which line"):
        patch.propose(remote, Model(GOOD))
    with pytest.raises(patch.PatchError, match="not in the last scan"):
        patch.propose("nope", Model(GOOD))
    with pytest.raises(patch.PatchError, match="would not change this.*Needs a redesign"):
        patch.propose(fid, Model({"can_fix": False, "explanation": "Needs a redesign."}))
    with pytest.raises(patch.PatchError, match="did not answer"):
        patch.propose(fid, Model(LLMError("rate limited")))
    (root / "app.py").write_bytes(b"\xff\xfe" + SRC.encode())
    with pytest.raises(patch.PatchError, match="not UTF-8"):
        patch.propose(fid, Model(GOOD))


def test_a_path_outside_the_scanned_folder_is_refused(repo, tmp_path):
    (tmp_path / "outside.py").write_text(SRC)
    with pytest.raises(patch.PatchError, match="outside"):
        patch._open(repo[0], "../outside.py")


def test_parses_knows_the_common_formats():
    assert patch.parses("a.json", '{"a": 1}') and not patch.parses("a.json", '{"a": ')
    assert patch.parses("ci.yml", "on: push\njobs: {}\n") and not patch.parses("ci.yml", "a: [1\nb: 2")
    assert patch.parses("Dockerfile", "anything")


def test_cli_speaks_one_line_of_json(repo, monkeypatch):
    root, fid, *_ = repo
    monkeypatch.setattr("argus.llm.provider.get_provider", lambda *_a, **_k: Model(GOOD))
    run = CliRunner().invoke
    r = run(app, ["fix", "--finding", fid, "--json"])
    assert r.exit_code == 0 and json.loads(r.stdout)["line"] == 5
    assert run(app, ["fix", "--finding", fid, "--apply"]).exit_code == 0
    assert b"{{ name }}" in (root / "app.py").read_bytes()
    assert run(app, ["fix", "--undo", "--json"]).exit_code == 0
    assert (root / "app.py").read_bytes() == SRC.encode()
    r = run(app, ["fix", "--undo", "--json"])
    assert r.exit_code == 1 and "no saved change" in json.loads(r.stdout)["error"]
    assert run(app, ["fix"]).exit_code != 0


def test_whole_repo_fix_keeps_line_ends(tmp_path):
    (tmp_path / "a.py").write_bytes(b"x = 1\ny = 2\n")
    diff = "@@ -1,2 +1,2 @@\n-x = 1\n+x = 3\n y = 2\n"
    apply_fixes(tmp_path, [FixResult("i", "a.py", diff, "")], apply=True)
    assert (tmp_path / "a.py").read_bytes() == b"x = 3\ny = 2\n"
