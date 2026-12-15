"""Tests for the top-level orchestration in argus/pipeline.py — the paths
that were previously only exercised manually via the CLI, not by the suite.
"""

from __future__ import annotations

import typer
import pytest

import argus.pipeline as pipeline
from argus.pipeline import run_scan, run_scan_batch, parse_targets_file, run_attack, run_audit, run_fix, run_pr_comment, export_last, _export, _reverify_fixes, _run_llm
from argus.compare import finding_signature
from argus.models import CodebaseMap, Finding, ScanResult, Severity
from argus.fix import AppliedFix


def test_run_scan_nonexistent_path_exits_cleanly(tmp_path, capsys):
    missing = tmp_path / "does-not-exist"
    with pytest.raises(typer.Exit) as exc_info:
        run_scan(str(missing), deep=False, depth=None, no_llm=True)
    assert exc_info.value.exit_code == 1
    assert "does not exist" in capsys.readouterr().out.lower()


def test_run_scan_end_to_end_on_vuln_repo(vuln_repo):
    result = run_scan(str(vuln_repo), deep=False, depth=None, no_llm=True)
    assert result is not None
    assert result.findings
    assert result.risk_score > 0


def test_run_scan_policy_fails_ci_on_matching_finding(vuln_repo):
    # vuln_repo has an injection finding; a policy that fails on injection
    # should make run_scan exit non-zero (the CI gate).
    (vuln_repo / "gate.toml").write_text(
        'default = "warn"\n\n[[rules]]\ncategory = "injection"\naction = "fail"\n',
        encoding="utf-8",
    )
    with pytest.raises(typer.Exit) as exc_info:
        run_scan(str(vuln_repo), deep=False, depth=None, no_llm=True,
                 policy=str(vuln_repo / "gate.toml"))
    assert exc_info.value.exit_code == 2


def test_run_scan_policy_passes_when_only_warnings(vuln_repo):
    (vuln_repo / "gate.toml").write_text('default = "warn"\n', encoding="utf-8")
    result = run_scan(str(vuln_repo), deep=False, depth=None, no_llm=True,
                      policy=str(vuln_repo / "gate.toml"))
    assert result is not None  # no exit raised


def test_run_scan_missing_policy_file_exits_cleanly(vuln_repo, capsys):
    with pytest.raises(typer.Exit) as exc_info:
        run_scan(str(vuln_repo), deep=False, depth=None, no_llm=True, policy="does-not-exist.toml")
    assert exc_info.value.exit_code == 1
    assert "policy file not found" in capsys.readouterr().out.lower()


def test_run_scan_auto_discovers_policy_in_target_dir(vuln_repo):
    # A .argus-policy.toml sitting in the target dir is applied with no --policy flag.
    (vuln_repo / ".argus-policy.toml").write_text(
        'default = "warn"\n\n[[rules]]\ncategory = "injection"\naction = "fail"\n',
        encoding="utf-8",
    )
    with pytest.raises(typer.Exit) as exc_info:
        run_scan(str(vuln_repo), deep=False, depth=None, no_llm=True)
    assert exc_info.value.exit_code == 2


def test_run_scan_gate_false_skips_policy_gating(vuln_repo):
    # gate=False (what `argus audit`'s Phase 1 uses) must not raise even when a
    # fail-policy would otherwise abort — the audit needs to reach Phase 2.
    (vuln_repo / ".argus-policy.toml").write_text(
        'default = "warn"\n\n[[rules]]\ncategory = "injection"\naction = "fail"\n',
        encoding="utf-8",
    )
    result = run_scan(str(vuln_repo), deep=False, depth=None, no_llm=True, gate=False)
    assert result is not None  # no typer.Exit raised


def test_explicit_fail_on_takes_precedence_over_auto_discovered_policy(tmp_path):
    # An explicit --fail-on is a deliberate choice; an auto-discovered policy
    # file must not silently override it. This repo has only a MEDIUM finding
    # (weak MD5): --fail-on critical won't trip, but the auto-policy WOULD fail
    # on the crypto category — so a clean return proves the policy was skipped.
    repo = tmp_path / "medium-only"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import hashlib\ndef h(p):\n    return hashlib.md5(p.encode()).hexdigest()\n",
        encoding="utf-8",
    )
    (repo / ".argus-policy.toml").write_text(
        'default = "warn"\n\n[[rules]]\ncategory = "crypto"\naction = "fail"\n',
        encoding="utf-8",
    )
    result = run_scan(str(repo), deep=False, depth=None, no_llm=True, fail_on="critical")
    assert result is not None  # --fail-on critical didn't trip; auto-policy was skipped


def test_parse_targets_file_skips_blank_lines_and_comments(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text("# a comment\n\nrepo-one\n  repo-two  \n# another\n", encoding="utf-8")
    assert parse_targets_file(str(f)) == ["repo-one", "repo-two"]


def test_run_scan_batch_empty_file_exits_cleanly(tmp_path, capsys):
    f = tmp_path / "empty.txt"
    f.write_text("# only comments\n\n", encoding="utf-8")
    with pytest.raises(typer.Exit) as exc_info:
        run_scan_batch(str(f), no_llm=True)
    assert exc_info.value.exit_code == 1
    assert "no targets" in capsys.readouterr().out.lower()


def test_run_scan_batch_scans_every_target_and_continues_past_a_bad_one(tmp_path, vuln_repo):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "app.py").write_text("print('hi')\n", encoding="utf-8")

    targets_file = tmp_path / "targets.txt"
    targets_file.write_text(
        f"{vuln_repo}\n{clean}\n{tmp_path / 'nonexistent'}\n", encoding="utf-8",
    )

    results = run_scan_batch(str(targets_file), no_llm=True)
    # One bad target is skipped, not fatal — the other two still ran.
    assert len(results) == 2
    assert any(r.findings for r in results)  # vuln_repo


def test_run_scan_batch_fail_on_gates_after_scanning_everything(tmp_path, vuln_repo, capsys):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "app.py").write_text("print('hi')\n", encoding="utf-8")

    targets_file = tmp_path / "targets.txt"
    targets_file.write_text(f"{vuln_repo}\n{clean}\n", encoding="utf-8")

    with pytest.raises(typer.Exit) as exc_info:
        run_scan_batch(str(targets_file), no_llm=True, fail_on="critical")
    assert exc_info.value.exit_code == 2
    out_text = capsys.readouterr().out.lower()
    assert "1 target(s) have a finding" in out_text  # the failing target is named, not just "something failed"


def test_run_scan_batch_no_fail_on_never_raises(tmp_path, vuln_repo):
    targets_file = tmp_path / "targets.txt"
    targets_file.write_text(f"{vuln_repo}\n", encoding="utf-8")
    results = run_scan_batch(str(targets_file), no_llm=True)  # fail_on=None
    assert len(results) == 1


def test_run_scan_diff_base_keeps_only_changed_file_findings(tmp_path):
    from git import Repo

    repo_dir = tmp_path / "gitrepo"
    repo = Repo.init(str(repo_dir), initial_branch="main")
    repo.config_writer().set_value("user", "email", "t@t.co").release()
    repo.config_writer().set_value("user", "name", "t").release()

    # main: a pre-existing weak-hash finding
    (repo_dir / "old.py").write_text(
        "import hashlib\ndef h(p):\n    return hashlib.md5(p.encode()).hexdigest()\n", encoding="utf-8")
    repo.index.add(["old.py"])
    repo.index.commit("base")

    # feature branch adds a new file with a command-injection finding
    repo.git.checkout("-b", "feature")
    (repo_dir / "new.py").write_text(
        "import os\ndef r(c):\n    os.system('ping ' + c)\n", encoding="utf-8")
    repo.index.add(["new.py"])
    repo.index.commit("feat")

    result = run_scan(str(repo_dir), deep=False, depth=None, no_llm=True, diff_base="main")
    files = {f.file for f in result.findings}
    assert "new.py" in files
    assert "old.py" not in files  # pre-existing, not in the diff


def test_run_scan_write_then_baseline_hides_preexisting_shows_new(tmp_path):
    repo = tmp_path / "legacy"
    repo.mkdir()
    (repo / "app.py").write_text(
        "import os\ndef r(c):\n    os.system('ping ' + c)\n", encoding="utf-8")
    bl = tmp_path / ".argus-baseline.json"

    # Snapshot the current state as accepted.
    run_scan(str(repo), deep=False, depth=None, no_llm=True, write_baseline=str(bl))
    assert bl.is_file()

    # Same code → nothing new gets through the baseline.
    result = run_scan(str(repo), deep=False, depth=None, no_llm=True, baseline=str(bl))
    assert result.findings == []

    # Introduce a brand-new finding → only it surfaces.
    (repo / "app.py").write_text(
        "import os\ndef r(c):\n    os.system('ping ' + c)\n    eval(c)\n", encoding="utf-8")
    result = run_scan(str(repo), deep=False, depth=None, no_llm=True, baseline=str(bl))
    assert result.findings  # the eval() is new
    assert all("os.system" not in (f.evidence or "") for f in result.findings)


def test_run_scan_missing_baseline_file_reports_all(vuln_repo, capsys):
    # A missing baseline isn't fatal (unlike --diff-base): warn and report all.
    result = run_scan(str(vuln_repo), deep=False, depth=None, no_llm=True,
                      baseline=str(vuln_repo / "nope.json"))
    assert result.findings
    assert "baseline file not found" in capsys.readouterr().out.lower()


def test_run_attack_without_url_or_target_exits_cleanly(capsys):
    with pytest.raises(typer.Exit) as exc_info:
        run_attack(target=None, url=None)
    assert exc_info.value.exit_code == 1
    assert "provide --url" in capsys.readouterr().out.lower()


def test_run_attack_treats_url_shaped_target_as_already_running(monkeypatch):
    # `target` (positional) is normally "a repo to Docker-sandbox" — but the
    # desktop app's single Target field passes whatever the user typed through
    # `target`, with no separate "already running" field. A URL-shaped target
    # must be attacked directly, and must never require Docker: this used to
    # unconditionally hit the "needs Docker" gate for a URL too, which is what
    # made "Strike the app" against an already-running app silently do nothing
    # in the desktop app whenever Docker wasn't installed/running.
    monkeypatch.setattr("argus.sandbox.docker_manager.docker_available", lambda: False)
    sandbox_started = []
    monkeypatch.setattr(
        "argus.sandbox.docker_manager.Sandbox",
        lambda *a, **k: sandbox_started.append(True),
    )
    # A closed local port refuses the connection immediately — ReconBot's own
    # unreachable-target handling completes the run without ever needing a
    # real server (see test_orchestrator.py's matching test).
    result = run_attack(target="http://127.0.0.1:1", url=None, assume_authorized=True)
    assert not sandbox_started, "a URL-shaped target must never be Docker-sandboxed"
    assert result is not None
    assert result.target == "http://127.0.0.1:1"


def test_run_attack_refuses_a_git_remote_url_passed_as_target(capsys):
    # Reproduced live: a `.git` clone URL is not a running app, but the old
    # URL-shaped-target detection matched any https:// string and sent real
    # attack traffic straight at github.com itself — every "finding" was
    # actually GitHub's own server responding to a guessed path (a redirect
    # misread as a confirmed admin panel, a 404 misread as an exposed file),
    # nothing to do with the target repo's actual security.
    with pytest.raises(typer.Exit) as exc_info:
        run_attack(target="https://github.com/user/repo.git", url=None, assume_authorized=True)
    assert exc_info.value.exit_code == 1
    out = capsys.readouterr().out.lower()
    assert "git remote" in out


def test_run_attack_refuses_a_git_remote_url_passed_as_explicit_url(capsys):
    # Same bug, reached through the explicit --url flag (or the desktop app's
    # "running app URL" field) instead of the positional target.
    with pytest.raises(typer.Exit) as exc_info:
        run_attack(target=None, url="https://github.com/user/repo.git", assume_authorized=True)
    assert exc_info.value.exit_code == 1
    out = capsys.readouterr().out.lower()
    assert "git remote" in out


def test_run_attack_refuses_without_authorization_confirmation(monkeypatch, capsys):
    monkeypatch.setattr("argus.authorization.confirm_authorization", lambda target, assume_yes: False)
    with pytest.raises(typer.Exit) as exc_info:
        run_attack(target=None, url="http://127.0.0.1:1")
    assert exc_info.value.exit_code == 1
    assert "not authorized" in capsys.readouterr().out.lower()


def test_run_attack_proceeds_when_authorization_confirmed(monkeypatch):
    monkeypatch.setattr("argus.authorization.confirm_authorization", lambda target, assume_yes: True)
    result = run_attack(target=None, url="http://127.0.0.1:1")
    assert result is not None
    assert result.target == "http://127.0.0.1:1"


def test_run_audit_skips_phase_2_without_docker_for_a_repo_target(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr("argus.sandbox.docker_manager.docker_available", lambda: False)
    (tmp_path / "app.py").write_text("print('hi')\n", encoding="utf-8")
    run_audit(str(tmp_path))
    out_text = capsys.readouterr().out.lower()
    assert "phase 2 needs docker" in out_text


def test_export_last_without_prior_scan_exits_cleanly(capsys):
    with pytest.raises(typer.Exit) as exc_info:
        export_last(fmt="html")
    assert exc_info.value.exit_code == 1
    assert "no previous scan" in capsys.readouterr().out.lower()


def test_export_unknown_format_exits_cleanly(capsys):
    result = ScanResult(target="t", phase="scan")
    with pytest.raises(typer.Exit) as exc_info:
        _export(result, "docx", None)
    assert exc_info.value.exit_code == 1
    assert "unknown format" in capsys.readouterr().out.lower()


def test_export_pdf_without_weasyprint_warns(tmp_path, capsys):
    # Mirrors the real dev environment: weasyprint isn't installed, so the
    # PDF path silently used to fall back to HTML with zero indication.
    result = ScanResult(target="t", phase="scan")
    path = _export(result, "pdf", str(tmp_path))
    out = capsys.readouterr().out
    if path.suffix != ".pdf":
        assert "weasyprint" in out.lower()


# ----- default report output location (no --output given) -----

def test_export_defaults_next_to_a_local_directory_target(tmp_path, monkeypatch):
    # Regression: previously always wrote to "./argus-report" relative to
    # the shell's cwd, so scanning some other local path from an unrelated
    # directory silently dropped the report there instead of near the
    # thing that was actually scanned.
    monkeypatch.chdir(tmp_path)
    other = tmp_path.parent / f"unrelated-target-{tmp_path.name}"
    other.mkdir()
    try:
        result = ScanResult(target=str(other), phase="scan")
        path = _export(result, "json", None)
        assert path.parent == other / "argus-report"
        assert not (tmp_path / "argus-report").exists()
    finally:
        import shutil
        shutil.rmtree(other, ignore_errors=True)


def test_export_defaults_next_to_a_local_file_target(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    other_dir = tmp_path.parent / f"unrelated-file-target-{tmp_path.name}"
    other_dir.mkdir()
    try:
        f = other_dir / "app.py"
        f.write_text("x = 1\n", encoding="utf-8")
        result = ScanResult(target=str(f), phase="scan")
        path = _export(result, "json", None)
        assert path.parent == other_dir / "argus-report"
    finally:
        import shutil
        shutil.rmtree(other_dir, ignore_errors=True)


def test_export_falls_back_to_cwd_default_for_a_url_target(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = ScanResult(target="https://github.com/user/repo", phase="scan")
    path = _export(result, "json", None)
    assert path.parent == tmp_path / "argus-report"


def test_export_explicit_output_always_wins(tmp_path):
    other = tmp_path / "explicit-out"
    result = ScanResult(target=str(tmp_path), phase="scan")
    path = _export(result, "json", str(other))
    assert path.parent == other


def test_signature_ignores_line_number():
    # A correct patch routinely shifts every line below it — the reverify
    # check must not treat that shift alone as "still vulnerable".
    a = finding_signature(Finding(title="Weak hash algorithm (MD5/SHA1)", severity="MEDIUM",
                                   category="crypto", file="app.py", line=5))
    b = finding_signature(Finding(title="  weak hash algorithm (md5/sha1)  ", severity="MEDIUM",
                                   category="crypto", file="APP.PY", line=90))
    assert a == b


def test_reverify_reports_confirmed_closed_when_finding_gone(monkeypatch, capsys):
    original = Finding(title="Weak hash algorithm (MD5/SHA1)", severity="MEDIUM",
                        category="crypto", file="app.py", line=5)
    fixed_scan = ScanResult(target="t", phase="scan")  # no findings — patch worked

    monkeypatch.setattr(pipeline, "_do_scan", lambda *a, **k: fixed_scan)

    applied = AppliedFix(finding_id=original.id, file="app.py", explanation="", diff="", written=True)
    _reverify_fixes("some/repo", [original], [applied])

    out_text = capsys.readouterr().out
    assert "confirmed closed" in out_text.lower()
    assert "still detected" not in out_text.lower()


def test_reverify_reports_still_detected_when_finding_persists(monkeypatch, capsys):
    original = Finding(title="Weak hash algorithm (MD5/SHA1)", severity="MEDIUM",
                        category="crypto", file="app.py", line=5)
    # Same signature still present post-patch (e.g. the LLM's fix was a no-op) —
    # line moved to 9, which must not make this look like a different finding.
    still_there = Finding(title="Weak hash algorithm (MD5/SHA1)", severity="MEDIUM",
                           category="crypto", file="app.py", line=9)
    fresh_scan = ScanResult(target="t", phase="scan")
    fresh_scan.extend([still_there])

    monkeypatch.setattr(pipeline, "_do_scan", lambda *a, **k: fresh_scan)

    applied = AppliedFix(finding_id=original.id, file="app.py", explanation="", diff="", written=True)
    _reverify_fixes("some/repo", [original], [applied])

    assert "still detected" in capsys.readouterr().out.lower()


def test_run_fix_apply_pr_end_to_end(tmp_path, monkeypatch):
    """Full run_fix(apply=True, pr=True) pipeline: real static scan finds a real
    vulnerability, a mocked LLM proposes a real patch, it's applied + reverified,
    then committed and pushed to a throwaway local 'origin' (never GitHub)."""
    from git import Repo

    from argus.llm.reasoning import FixResult

    # A throwaway bare "remote" — commit_and_push_fixes pushes here, not GitHub.
    bare = tmp_path / "origin.git"
    Repo.init(str(bare), bare=True)

    work = tmp_path / "work"
    work.mkdir()
    vulnerable = "import os\ndef r(c):\n    os.system('ping ' + c)\n"
    (work / "app.py").write_text(vulnerable, encoding="utf-8")

    repo = Repo.init(str(work))
    repo.config_writer().set_value("user", "email", "t@t.co").release()
    repo.config_writer().set_value("user", "name", "t").release()
    repo.index.add(["app.py"])
    repo.index.commit("initial")
    repo.create_remote("origin", str(bare))
    repo.git.push("--set-upstream", "origin", repo.active_branch.name)

    fixed = "import os\ndef r(c):\n    subprocess.run(['ping', c])\n"
    diff = (
        "--- a/app.py\n+++ b/app.py\n@@ -1,3 +1,3 @@\n"
        " import os\n"
        " def r(c):\n"
        "-    os.system('ping ' + c)\n"
        "+    subprocess.run(['ping', c])\n"
    )

    class _FakeProvider:
        name = "fake"
        model = "fake-model"

    monkeypatch.setattr("argus.llm.provider.get_provider", lambda settings, **k: _FakeProvider())
    monkeypatch.setattr(
        "argus.llm.reasoning.generate_fixes",
        lambda provider, root, findings, on_progress=None: [
            FixResult(finding_id=findings[0].id, file="app.py", diff=diff, explanation="use subprocess.run")
        ] if findings else [],
    )
    monkeypatch.setenv("GH_TOKEN", "fake-token-for-auth-check-only")
    monkeypatch.setattr("argus.fixpr.shutil.which", lambda name: None if name == "gh" else "/usr/bin/" + name)

    run_fix(str(work), apply=True, pr=True)

    assert (work / "app.py").read_text(encoding="utf-8") == fixed
    # A new branch was created, committed, and pushed to the throwaway remote.
    assert repo.active_branch.name.startswith("argus/auto-fix-")
    remote_branches = [r.name for r in repo.remotes.origin.refs]
    assert f"origin/{repo.active_branch.name}" in remote_branches


def test_run_fix_pr_without_apply_exits_cleanly(tmp_path, capsys):
    with pytest.raises(typer.Exit) as exc_info:
        run_fix(str(tmp_path), apply=False, pr=True)
    assert exc_info.value.exit_code == 1
    assert "--pr requires --apply" in capsys.readouterr().out.lower()


def test_run_fix_pr_without_github_auth_exits_cleanly(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr("argus.fixpr.shutil.which", lambda _: None)
    with pytest.raises(typer.Exit) as exc_info:
        run_fix(str(tmp_path), apply=True, pr=True)
    assert exc_info.value.exit_code == 1
    assert "no github authentication" in capsys.readouterr().out.lower()


def test_run_fix_pr_dirty_repo_exits_cleanly(tmp_path, monkeypatch, capsys):
    from git import Repo

    repo = Repo.init(str(tmp_path))
    repo.config_writer().set_value("user", "email", "t@t.co").release()
    repo.config_writer().set_value("user", "name", "t").release()
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    repo.index.add(["app.py"])
    repo.index.commit("initial")
    (tmp_path / "app.py").write_text("x = 2\n", encoding="utf-8")  # now dirty

    monkeypatch.setenv("GH_TOKEN", "fake-token")
    with pytest.raises(typer.Exit) as exc_info:
        run_fix(str(tmp_path), apply=True, pr=True)
    assert exc_info.value.exit_code == 1
    assert "uncommitted changes" in capsys.readouterr().out.lower()


def test_run_pr_comment_noop_outside_pr_context(capsys, monkeypatch):
    monkeypatch.setattr("argus.prcomments.context_from_env", lambda: None)
    run_pr_comment()  # must not raise
    assert "skipping pr comments" in capsys.readouterr().out.lower()


def test_run_pr_comment_noop_when_no_saved_scan(capsys, monkeypatch):
    from argus.prcomments import PrContext

    monkeypatch.setattr("argus.prcomments.context_from_env",
                        lambda: PrContext(owner="a", repo="b", pr_number=1, commit_sha="s", token="t"))
    monkeypatch.setattr("argus.state.load_result", lambda: None)
    run_pr_comment()
    assert "no findings" in capsys.readouterr().out.lower()


def test_run_pr_comment_posts_findings_from_last_scan(capsys, monkeypatch):
    from argus.prcomments import PrCommentResult, PrContext

    scan = ScanResult(target="t", phase="scan")
    scan.extend([Finding(title="X", severity="HIGH", category="c", detector="d", file="a.py", line=1)])

    monkeypatch.setattr("argus.prcomments.context_from_env",
                        lambda: PrContext(owner="a", repo="b", pr_number=1, commit_sha="s", token="t"))
    monkeypatch.setattr("argus.state.load_result", lambda: scan)

    async def fake_post(ctx, findings, client=None):
        assert len(findings) == 1
        return PrCommentResult(posted=1)

    monkeypatch.setattr("argus.prcomments.post_review_comments", fake_post)
    run_pr_comment()
    assert "posted 1 comment" in capsys.readouterr().out.lower()


# ----- LLM taint-tracing mode (roadmap v0.4.6) -----

def test_run_llm_taint_flag_calls_taint_trace_and_extends_findings(tmp_path, monkeypatch, capsys):
    class _FakeProvider:
        name = "fake"
        model = "fake-model"

    result = ScanResult(target="t", phase="scan")
    result.codebase_map = CodebaseMap(root=str(tmp_path), high_risk_files=["auth.py"])

    tainted = Finding(title="Tainted flow", severity=Severity.CRITICAL, category="taint-trace",
                       detector="llm-taint", file="auth.py", line=5)

    calls = []
    monkeypatch.setattr("argus.llm.provider.get_provider", lambda settings, **k: _FakeProvider())
    monkeypatch.setattr("argus.llm.reasoning.enrich_findings", lambda *a, **k: ([], 0))
    monkeypatch.setattr(
        "argus.llm.reasoning.taint_trace",
        lambda provider, root, files, **k: (calls.append(files) or [tainted]),
    )

    _run_llm(object(), tmp_path, result, deep=False, taint=True)

    assert calls == [["auth.py"]]
    assert tainted in result.findings
    assert "1 complete source-to-sink" in capsys.readouterr().out


def test_run_llm_taint_flag_off_does_not_call_taint_trace(tmp_path, monkeypatch):
    class _FakeProvider:
        name = "fake"
        model = "fake-model"

    result = ScanResult(target="t", phase="scan")
    result.codebase_map = CodebaseMap(root=str(tmp_path), high_risk_files=["auth.py"])

    called = []
    monkeypatch.setattr("argus.llm.provider.get_provider", lambda settings, **k: _FakeProvider())
    monkeypatch.setattr("argus.llm.reasoning.enrich_findings", lambda *a, **k: ([], 0))
    monkeypatch.setattr("argus.llm.reasoning.taint_trace", lambda *a, **k: called.append(1) or [])

    _run_llm(object(), tmp_path, result, deep=False, taint=False)

    assert called == []


# ----- machine-readable attack-event stream (desktop live feed) -----

def test_stream_event_off_by_default(capsys, monkeypatch):
    from argus.pipeline import _stream_event
    monkeypatch.delenv("ARGUS_EVENT_STREAM", raising=False)
    _stream_event("INJECTOR", "SQL injection", "crit")
    assert capsys.readouterr().out == ""


def test_stream_event_emits_sentinel_json_when_enabled(capsys, monkeypatch):
    import json
    from argus.pipeline import _stream_event, _EVENT_SENTINEL
    monkeypatch.setenv("ARGUS_EVENT_STREAM", "1")
    _stream_event("INJECTOR", "SQL injection (error-based)", "crit")
    line = capsys.readouterr().out.strip()
    assert line.startswith(_EVENT_SENTINEL)
    payload = json.loads(line[len(_EVENT_SENTINEL):])
    assert payload == {"agent": "INJECTOR", "text": "SQL injection (error-based)", "sev": "crit"}


def _event_texts(stdout: str) -> list[str]:
    """Decode the sentinel-prefixed event lines out of captured stdout, so a
    test asserts on what the desktop app actually receives rather than on the
    JSON-escaped bytes (an em-dash on the wire is ``\\u2014``, not ``—``)."""
    import json
    from argus.pipeline import _EVENT_SENTINEL

    texts = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith(_EVENT_SENTINEL):
            texts.append(json.loads(line[len(_EVENT_SENTINEL):])["text"])
    return texts


def test_run_llm_streams_per_finding_progress(tmp_path, monkeypatch, capsys):
    """Enrichment is one sequential LLM call per finding — minutes to tens of
    minutes on a local model. The desktop app reads this event stream, not
    Rich's progress bar, so without a per-finding event the whole step goes
    silent and is indistinguishable from a hang (it was reported as one)."""
    class _FakeProvider:
        name = "fake"
        model = "fake-model"

    result = ScanResult(target="t", phase="scan")
    result.findings = [
        Finding(title="A", severity=Severity.HIGH, category="c", detector="d"),
        Finding(title="B", severity=Severity.LOW, category="c", detector="d"),
    ]

    def _fake_enrich(provider, root, findings, *, on_progress=None, **kw):
        for i in range(1, len(findings) + 1):
            on_progress(i, len(findings))
        return findings, 1

    monkeypatch.setenv("ARGUS_EVENT_STREAM", "1")
    monkeypatch.setattr("argus.llm.provider.get_provider", lambda settings, **k: _FakeProvider())
    monkeypatch.setattr("argus.llm.reasoning.enrich_findings", _fake_enrich)

    _run_llm(object(), tmp_path, result, deep=False, taint=False)

    texts = _event_texts(capsys.readouterr().out)
    assert "Reasoning over finding 1 of 2…" in texts
    assert "Reasoning over finding 2 of 2…" in texts
    assert any("judged 1 finding(s) false positive(s)" in t for t in texts)


def test_run_llm_streams_deep_review_progress(tmp_path, monkeypatch, capsys):
    """Same silence problem for the --deep pass, which is slower still (it
    reads whole files rather than a snippet around each finding)."""
    class _FakeProvider:
        name = "fake"
        model = "fake-model"

    result = ScanResult(target="t", phase="scan")
    result.codebase_map = CodebaseMap(root=str(tmp_path), high_risk_files=["auth.py", "api.py"])

    def _fake_review(provider, root, files, *, on_progress=None, **kw):
        for i in range(1, len(files) + 1):
            on_progress(i, len(files))
        return []

    monkeypatch.setenv("ARGUS_EVENT_STREAM", "1")
    monkeypatch.setattr("argus.llm.provider.get_provider", lambda settings, **k: _FakeProvider())
    monkeypatch.setattr("argus.llm.reasoning.enrich_findings", lambda *a, **k: ([], 0))
    monkeypatch.setattr("argus.llm.reasoning.freeform_review", _fake_review)

    _run_llm(object(), tmp_path, result, deep=True, taint=False)

    texts = _event_texts(capsys.readouterr().out)
    assert "Deep review — file 1 of 2…" in texts
    assert "Deep review — file 2 of 2…" in texts
