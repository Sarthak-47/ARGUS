"""GitHub Actions workflow analysis.

Reads ``.github/workflows/*.yml`` and composite ``action.yml`` files and checks
for the patterns behind real CI compromises:

- template injection: an attacker-controlled ``${{ github.event... }}`` value
  pasted into a ``run:`` script (or github-script), where it runs as code;
- "pwn requests": ``pull_request_target`` / ``workflow_run`` workflows that
  check out and run the pull request's own code with the base repo's secrets;
- ``toJSON(secrets)``, the dump-every-secret step planted by the Shai-Hulud worm;
- third-party actions pinned to a movable tag instead of a commit SHA (the
  tj-actions/changed-files compromise repointed its tags);
- ``permissions: write-all``;
- self-hosted runners on workflows that outside pull requests can trigger;
- checkout that leaves the token on disk in a job that uploads artifacts.

If zizmor is installed, its findings are merged in as well.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import yaml

from argus.config.defaults import IGNORE_DIRS
from argus.models import Finding, Severity

# Context values an outside contributor can set (issue/PR titles and bodies,
# branch names, commit messages, comment text…).
_UNTRUSTED = re.compile(
    r"github\.event\.(?:"
    r"issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)"
    r"|pages\.[^.\s}]+\.page_name|commits\.[^.\s}]+\.(?:message|author\.(?:email|name))"
    r"|head_commit\.(?:message|author\.(?:email|name))"
    r"|workflow_run\.(?:head_branch|head_commit\.(?:message|author\.(?:email|name))|display_title)"
    r")|github\.head_ref"
)
_EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)
_INPUTS = re.compile(r"\binputs\.[A-Za-z0-9_-]+")
_SHA = re.compile(r"^[0-9a-f]{40}$")
_FIRST_PARTY = ("actions/", "github/")
_PR_TRIGGERS = {"pull_request_target", "workflow_run"}
_PUBLIC_TRIGGERS = {"pull_request", "pull_request_target", "issue_comment", "issues",
                    "discussion", "discussion_comment", "workflow_run", "fork"}
_HEAD_REF = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref"
    r"|github\.event\.workflow_run\.head_(?:sha|branch)|refs/pull/"
)


def _uploads_workspace(path) -> bool:
    for p in str(path or "").splitlines():
        p = p.strip().strip("'\"")
        if p in (".", "./", "*", "**", "./*", "./**") or "github.workspace" in p:
            return True
    return False


def _triggers(doc: dict) -> set[str]:
    # PyYAML reads a bare `on:` key as the boolean True.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(t) for t in on}
    if isinstance(on, dict):
        return {str(t) for t in on}
    return set()


def _line_of(lines: list[str], needle: str, start: int = 0) -> int | None:
    needle = needle.strip()
    if not needle:
        return None
    first = needle.splitlines()[0].strip()
    for i in range(start, len(lines)):
        if first in lines[i]:
            return i + 1
    return None


def _finding(rel, line, title, sev, evidence, description, fix, cwe, confidence="high", rule=""):
    return Finding(
        title=title, severity=sev, category="ci-cd", detector=f"cicd:{rule}" if rule else "cicd",
        file=rel, line=line, evidence=evidence[:200], description=description, fix=fix,
        cwe=cwe, confidence=confidence,
    )


def _steps(job: dict) -> list[dict]:
    steps = job.get("steps") if isinstance(job, dict) else None
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def _scripts(step: dict) -> list[str]:
    out = []
    if isinstance(step.get("run"), str):
        out.append(step["run"])
    uses = str(step.get("uses", ""))
    with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
    if uses.startswith("actions/github-script") and isinstance(with_.get("script"), str):
        out.append(with_["script"])
    return out


def _check_steps(rel, lines, steps, *, composite: bool, triggers: set[str]) -> list[Finding]:
    found: list[Finding] = []
    for step in steps:
        for script in _scripts(step):
            for m in _EXPR.finditer(script):
                expr = m.group(1).strip()
                line = _line_of(lines, m.group(0))
                if _UNTRUSTED.search(expr):
                    found.append(_finding(
                        rel, line, "Template injection in a workflow script", Severity.HIGH,
                        m.group(0),
                        f"`{m.group(0)}` is text an outside contributor controls (a title, body, "
                        "branch name or commit message), and GitHub pastes it into the script "
                        "before it runs, so a crafted value runs as shell code with this job's "
                        "token and secrets.",
                        "Pass it through an environment variable instead: `env: VALUE: ${{ ... }}` "
                        "and use \"$VALUE\" in the script.",
                        "CWE-94", rule="template-injection"))
                elif _INPUTS.search(expr) and (composite or "workflow_call" in triggers):
                    found.append(_finding(
                        rel, line, "Input pasted into a workflow script", Severity.MEDIUM,
                        m.group(0),
                        f"`{m.group(0)}` is pasted into the script before it runs. Whoever calls "
                        "this action or reusable workflow controls the value, so it can inject "
                        "shell commands.",
                        "Pass the input through an environment variable and quote it in the script.",
                        "CWE-94", confidence="medium", rule="template-injection"))
            if re.search(r"toJSON\s*\(\s*secrets\s*\)", script, re.I):
                found.append(_finding(
                    rel, _line_of(lines, "toJSON(secrets"), "Workflow dumps every secret",
                    Severity.CRITICAL, "toJSON(secrets)",
                    "This step serialises all of the repository's secrets at once, which no "
                    "normal build needs. The Shai-Hulud worm planted exactly this step to "
                    "exfiltrate credentials.",
                    "Remove the step and rotate every secret if you didn't add it yourself; "
                    "reference only the specific secrets a step needs.",
                    "CWE-200", rule="secrets-dump"))
    # toJSON(secrets) outside a script (e.g. in env:) is just as bad.
    return found


def _uses_findings(rel, lines, doc_text_uses: list[str]) -> list[Finding]:
    found, seen = [], set()
    for uses in doc_text_uses:
        if uses.startswith(("./", "docker://")) or "@" not in uses or uses in seen:
            continue
        seen.add(uses)
        action, _, ref = uses.partition("@")
        if uses.startswith(_FIRST_PARTY) or _SHA.match(ref):
            continue
        found.append(_finding(
            rel, _line_of(lines, uses), "Third-party action not pinned to a commit",
            Severity.MEDIUM, f"uses: {uses}",
            f"`{action}` is referenced by `{ref}`, which its owner (or anyone who takes over "
            "the repo) can move to different code. That's how the tj-actions/changed-files "
            "compromise reached about 23,000 repositories.",
            f"Pin to the full commit SHA and keep the tag as a comment: "
            f"`uses: {action}@<40-char sha> # {ref}`.",
            "CWE-829", rule="unpinned-uses"))
    return found


def _all_uses(node) -> list[str]:
    out = []
    if isinstance(node, dict):
        for k, v in node.items():
            if k == "uses" and isinstance(v, str):
                out.append(v.strip())
            else:
                out.extend(_all_uses(v))
    elif isinstance(node, list):
        for v in node:
            out.extend(_all_uses(v))
    return out


def analyze_workflow(rel: str, text: str) -> list[Finding]:
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    if not isinstance(doc, dict):
        return []
    lines = text.splitlines()
    found: list[Finding] = []

    if "runs" in doc and isinstance(doc["runs"], dict):  # composite action.yml
        found += _check_steps(rel, lines, _steps(doc["runs"]), composite=True, triggers=set())
        found += _uses_findings(rel, lines, _all_uses(doc["runs"]))
        return found

    triggers = _triggers(doc)
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}

    if doc.get("permissions") == "write-all":
        found.append(_finding(
            rel, _line_of(lines, "write-all"), "Workflow grants every permission",
            Severity.MEDIUM, "permissions: write-all",
            "Every job's token can push code, edit releases and change settings, so any "
            "step that's compromised can too.",
            "Set `permissions: contents: read` at the top and grant more per job only where needed.",
            "CWE-250", rule="excessive-permissions"))

    for name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = _steps(job)
        found += _check_steps(rel, lines, steps, composite=False, triggers=triggers)

        if job.get("permissions") == "write-all":
            found.append(_finding(
                rel, _line_of(lines, "write-all"), f"Job '{name}' grants every permission",
                Severity.MEDIUM, "permissions: write-all",
                "This job's token can push code, edit releases and change settings.",
                "Grant only the permissions this job uses.", "CWE-250",
                rule="excessive-permissions"))

        if triggers & _PR_TRIGGERS:
            for step in steps:
                uses = str(step.get("uses", ""))
                with_ = step.get("with") if isinstance(step.get("with"), dict) else {}
                ref = str(with_.get("ref", ""))
                if uses.startswith("actions/checkout") and _HEAD_REF.search(ref):
                    trig = ", ".join(sorted(triggers & _PR_TRIGGERS))
                    found.append(_finding(
                        rel, _line_of(lines, ref), "Workflow runs pull request code with secrets",
                        Severity.CRITICAL, f"on: {trig}; checkout ref: {ref}",
                        f"`{trig}` runs with the base repository's token and secrets, and job "
                        f"'{name}' checks out the pull request's own code. Anyone who opens a PR "
                        "can change what that code does (a build script, a test, a package "
                        "install hook) and take the secrets.",
                        "Use the `pull_request` trigger for anything that builds or runs PR code; "
                        "if you need `pull_request_target`, don't check out the PR head, or "
                        "split the work so the privileged job only reads artifacts.",
                        "CWE-829", rule="dangerous-triggers"))

        runs_on = job.get("runs-on")
        labels = [runs_on] if isinstance(runs_on, str) else runs_on if isinstance(runs_on, list) else []
        if "self-hosted" in [str(x) for x in labels] and triggers & _PUBLIC_TRIGGERS:
            found.append(_finding(
                rel, _line_of(lines, "self-hosted"), "Self-hosted runner on a public trigger",
                Severity.MEDIUM, f"runs-on: {labels}",
                f"Job '{name}' runs on your own machine and can be triggered by "
                f"{', '.join(sorted(triggers & _PUBLIC_TRIGGERS))}. In a public repository, "
                "outside contributors can then run code on that machine and persist there.",
                "Use GitHub-hosted runners for workflows outside contributors can trigger, or "
                "require approval for fork PRs.", "CWE-284", confidence="medium",
                rule="self-hosted-runner"))

        checkout_keeps_token = any(
            str(s.get("uses", "")).startswith("actions/checkout")
            and str((s.get("with") or {}).get("persist-credentials", "true")).lower() != "false"
            for s in steps)
        # Only an upload that includes the checkout folder itself (and so .git/config).
        uploads = any(
            str(s.get("uses", "")).startswith("actions/upload-artifact")
            and _uploads_workspace((s.get("with") or {}).get("path"))
            for s in steps)
        if checkout_keeps_token and uploads:
            found.append(_finding(
                rel, _line_of(lines, "actions/upload-artifact"),
                "Checkout token may be uploaded with build artifacts", Severity.MEDIUM,
                f"job '{name}': actions/checkout + actions/upload-artifact",
                "actions/checkout writes the job's token into .git/config. If the uploaded "
                "artifact includes the checkout directory, anyone who can download artifacts "
                "gets the token.",
                "Add `persist-credentials: false` to the checkout step.",
                "CWE-522", confidence="medium", rule="artipacked"))

    if re.search(r"toJSON\s*\(\s*secrets\s*\)", text, re.I) and not any(
            f.detector == "cicd:secrets-dump" for f in found):
        found.append(_finding(
            rel, _line_of(lines, "secrets)"), "Workflow dumps every secret", Severity.CRITICAL,
            "toJSON(secrets)",
            "This workflow serialises all of the repository's secrets at once, which no normal "
            "build needs. The Shai-Hulud worm planted exactly this to exfiltrate credentials.",
            "Remove it and rotate every secret if you didn't add it yourself.",
            "CWE-200", rule="secrets-dump"))

    found += _uses_findings(rel, lines, _all_uses(jobs))
    return found


def _workflow_files(root: Path) -> list[Path]:
    files: list[Path] = []
    wf = root / ".github" / "workflows"
    if wf.is_dir():
        files += sorted(p for p in wf.iterdir() if p.suffix in (".yml", ".yaml") and p.is_file())
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fn in filenames:
            if fn in ("action.yml", "action.yaml"):
                files.append(Path(dirpath) / fn)
    return files


def _zizmor(root: Path, timeout: int = 180) -> list[Finding]:
    if shutil.which("zizmor") is None:
        return []
    try:
        proc = subprocess.run(["zizmor", "--format", "sarif", "--offline", str(root)],
                              capture_output=True, text=True, timeout=timeout)
        data = json.loads(proc.stdout or "{}")
    except (subprocess.SubprocessError, OSError, json.JSONDecodeError):
        return []
    sev = {"error": Severity.HIGH, "warning": Severity.MEDIUM, "note": Severity.LOW}
    out = []
    for run in data.get("runs", []):
        for res in run.get("results", []):
            loc = ((res.get("locations") or [{}])[0].get("physicalLocation") or {})
            uri = (loc.get("artifactLocation") or {}).get("uri", "")
            try:
                rel = str(Path(uri).resolve().relative_to(root.resolve())).replace("\\", "/")
            except ValueError:
                rel = uri.replace("\\", "/")
            msg = (res.get("message") or {}).get("text", "")
            out.append(Finding(
                title=f"zizmor: {res.get('ruleId', 'finding')}",
                severity=sev.get(str(res.get("level", "warning")), Severity.MEDIUM),
                category="ci-cd", detector=f"zizmor:{res.get('ruleId', '')}",
                file=rel, line=(loc.get("region") or {}).get("startLine"),
                evidence=msg[:200], description=msg,
                fix="See https://docs.zizmor.sh/audits/ for this audit.", confidence="medium",
            ))
    return out


def scan_cicd(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for path in _workflow_files(root):
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        rel = str(path.relative_to(root)).replace("\\", "/")
        findings.extend(analyze_workflow(rel, text))
    # zizmor covers more audits; keep its results where Argus didn't already
    # report something on the same line.
    have = {(f.file, f.line) for f in findings}
    findings.extend(z for z in _zizmor(root) if (z.file, z.line) not in have)
    unique, seen = [], set()
    for f in findings:  # the same expression repeated on one line
        key = (f.file, f.line, f.detector, f.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    return unique
