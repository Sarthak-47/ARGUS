"""GitHub Actions analysis: each check fires on the unsafe workflow and not on the fixed one."""

from __future__ import annotations

import textwrap

from argus.scanner.cicd import analyze_workflow, scan_cicd

SHA = "a" * 40


def _rules(yml: str) -> set[str]:
    return {f.detector for f in analyze_workflow("w.yml", textwrap.dedent(yml))}


def test_template_injection_in_run():
    bad = """
    on: issues
    jobs:
      t:
        runs-on: ubuntu-latest
        steps:
          - run: echo "${{ github.event.issue.title }}"
    """
    good = """
    on: issues
    jobs:
      t:
        runs-on: ubuntu-latest
        steps:
          - env: {TITLE: "${{ github.event.issue.title }}"}
            run: echo "$TITLE"
    """
    assert "cicd:template-injection" in _rules(bad)
    assert "cicd:template-injection" not in _rules(good)


def test_template_injection_in_github_script_and_head_ref():
    assert "cicd:template-injection" in _rules("""
    on: pull_request
    jobs:
      t:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/github-script@v7
            with:
              script: console.log("${{ github.head_ref }}")
    """)


def test_trusted_context_is_not_injection():
    assert "cicd:template-injection" not in _rules("""
    on: push
    jobs:
      t:
        runs-on: ubuntu-latest
        steps:
          - run: echo "${{ github.sha }} ${{ github.repository }}"
    """)


def test_pwn_request():
    bad = """
    on: pull_request_target
    jobs:
      build:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
            with:
              ref: ${{ github.event.pull_request.head.sha }}
          - run: npm install && npm test
    """
    good = bad.replace("pull_request_target", "pull_request")
    findings = analyze_workflow("w.yml", textwrap.dedent(bad))
    pwn = [f for f in findings if f.detector == "cicd:dangerous-triggers"]
    assert pwn and pwn[0].severity.value == "CRITICAL" and pwn[0].line == 9
    assert "cicd:dangerous-triggers" not in _rules(good)


def test_secrets_dump_in_run_and_env():
    assert "cicd:secrets-dump" in _rules("""
    on: push
    jobs:
      x:
        runs-on: ubuntu-latest
        steps:
          - run: echo '${{ toJSON(secrets) }}' | base64
    """)
    assert "cicd:secrets-dump" in _rules("""
    on: push
    jobs:
      x:
        runs-on: ubuntu-latest
        env:
          ALL: ${{ toJSON(secrets) }}
        steps:
          - run: ./build.sh
    """)


def test_unpinned_third_party_action():
    bad = """
    on: push
    jobs:
      x:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
          - uses: tj-actions/changed-files@v45
          - uses: ./local-action
    """
    findings = [f for f in analyze_workflow("w.yml", textwrap.dedent(bad)) if f.detector == "cicd:unpinned-uses"]
    assert [f.evidence for f in findings] == ["uses: tj-actions/changed-files@v45"]
    assert "cicd:unpinned-uses" not in _rules(bad.replace("@v45", "@" + SHA))


def test_write_all_and_self_hosted_and_artipacked():
    rules = _rules("""
    on: [pull_request]
    permissions: write-all
    jobs:
      x:
        runs-on: [self-hosted, linux]
        steps:
          - uses: actions/checkout@v4
          - uses: actions/upload-artifact@v4
            with: {path: .}
    """)
    assert "cicd:artipacked" not in _rules("""
    on: push
    jobs:
      x:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
          - uses: actions/upload-artifact@v4
            with: {path: dist/}
    """)
    assert {"cicd:excessive-permissions", "cicd:self-hosted-runner", "cicd:artipacked"} <= rules
    fixed = _rules("""
    on: [pull_request]
    permissions: {contents: read}
    jobs:
      x:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@v4
            with: {persist-credentials: false}
          - uses: actions/upload-artifact@v4
    """)
    assert not fixed & {"cicd:excessive-permissions", "cicd:self-hosted-runner", "cicd:artipacked"}


def test_composite_action_inputs_injection(tmp_path):
    (tmp_path / "action.yml").write_text(textwrap.dedent("""
    name: x
    inputs: {target: {required: true}}
    runs:
      using: composite
      steps:
        - shell: bash
          run: argus scan ${{ inputs.target }}
    """), encoding="utf-8")
    [f] = scan_cicd(tmp_path)
    assert f.detector == "cicd:template-injection" and f.file == "action.yml"


def test_workflow_dir_is_found_and_bad_yaml_is_skipped(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    wf.mkdir(parents=True)
    (wf / "ok.yml").write_text("on: issues\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n"
                               "      - run: echo ${{ github.event.issue.body }}\n", encoding="utf-8")
    (wf / "broken.yml").write_text("on: [push\n  : :", encoding="utf-8")
    assert {f.file for f in scan_cicd(tmp_path)} == {".github/workflows/ok.yml"}
