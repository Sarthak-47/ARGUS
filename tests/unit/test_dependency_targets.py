"""The dependency audit must audit the scanned repo, never Argus's own environment."""

import subprocess

from argus.scanner import dependencies
from argus.scanner.ingestion import build_map


def _capture(monkeypatch):
    calls = []
    monkeypatch.setattr(dependencies.shutil, "which", lambda name: "/bin/" + name)

    def fake_run(cmd, cwd, timeout=120):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, stdout='{"dependencies": []}', stderr="")

    monkeypatch.setattr(dependencies, "_run", fake_run)
    return calls


def test_requirements_txt_is_audited_by_file(tmp_path, monkeypatch):
    calls = _capture(monkeypatch)
    (tmp_path / "requirements.txt").write_text("requests==2.0\n", encoding="utf-8")
    dependencies.audit_pip(tmp_path)
    assert calls[0][-2:] == ["-r", "requirements.txt"]


def test_pyproject_only_audits_the_project_not_the_environment(tmp_path, monkeypatch):
    calls = _capture(monkeypatch)
    (tmp_path / "pyproject.toml").write_text("[project]\nname='x'\n", encoding="utf-8")
    dependencies.audit_pip(tmp_path)
    assert calls[0][-1] == "."


def test_pipfile_lock_only_is_skipped_with_a_note_not_run_bare(tmp_path, monkeypatch):
    calls = _capture(monkeypatch)
    (tmp_path / "Pipfile.lock").write_text("{}", encoding="utf-8")
    findings, note = dependencies.audit_pip(tmp_path)
    assert calls == [] and findings == []
    assert "requirements.txt" in note


def test_mixed_case_manifests_are_recognised(tmp_path):
    for name in ("Pipfile", "Gemfile", "Gemfile.lock", "Cargo.toml", "package.json"):
        (tmp_path / name).write_text("", encoding="utf-8")
    assert set(build_map(tmp_path).dependency_manifests) == {
        "Pipfile", "Gemfile", "Gemfile.lock", "Cargo.toml", "package.json"}
