"""Top-level orchestration for scan / attack / audit / report.

This is the spine the CLI commands call into. ``run_scan`` executes the full
Phase-1 pipeline: ingest → built-in rules + Semgrep → dependency audit → secret
scan → git-history scan → optional LLM enrichment → persist → render. Phase 2
(``run_attack``) is wired as a clearly-marked stub until the agent swarm lands.
"""

from __future__ import annotations

import os
import re
import shutil
import time
from pathlib import Path

import typer

from argus.cli import output as out
from argus.config import load_settings
from argus.config.defaults import REPORT_FORMATS
from argus.models import Finding, ScanResult

# Machine-readable attack-event stream. Off by default (the CLI shows the Rich
# feed and nothing else). The desktop shell sets ARGUS_EVENT_STREAM=1 and reads
# these sentinel-prefixed JSON lines off stdout to drive a live per-agent feed,
# while ignoring every other (Rich-decorated) line.
_EVENT_SENTINEL = "@@ARGUS_EVENT@@"


# Sites that host other people's repositories. A repo page there is something to
# clone, never an app to attack, with or without the ".git" ending.
_CODE_HOSTS = {"github.com", "gitlab.com", "bitbucket.org", "codeberg.org", "git.sr.ht",
               "dev.azure.com", "gitee.com", "huggingface.co"}


def _looks_like_git_remote(target: str) -> bool:
    """A git clone URL, not a running app to send HTTP attack traffic at —
    same shape ``argus/scanner/ingestion.py``'s ``_looks_like_url`` treats as
    "clone this", just narrowed to exclude a plain running-app URL (which
    *should* still be attacked directly)."""
    from urllib.parse import urlparse

    if target.endswith(".git") or target.startswith(("git@", "ssh://")):
        return True
    host = (urlparse(target).hostname or "").lower()
    return host.removeprefix("www.") in _CODE_HOSTS


def _stream_event(agent: str, text: str, sev: str, **data) -> None:
    """Send one line to the desktop app. ``data`` carries the structured part
    (``kind`` plus its fields); a line without it is just text for the feed."""
    if os.environ.get("ARGUS_EVENT_STREAM") != "1":
        return
    import json
    import sys

    try:
        sys.stdout.write(_EVENT_SENTINEL + json.dumps({"agent": agent, "text": text, "sev": sev, **data}) + "\n")
        sys.stdout.flush()
    except Exception:  # never let telemetry break the attack
        pass


DEPTHS = ("quick", "standard", "deep")


def apply_depth(depth: str | None, *, deep: bool, no_llm: bool, taint: bool) -> tuple[bool, bool, bool]:
    """Turn a ``--depth`` preset into the real scan switches it stands for.

    ``quick`` is the deterministic scan only (no AI layer), ``standard`` is the
    default (AI triage of findings), ``deep`` adds the free-form AI review and
    taint tracing of high-risk files. Explicit flags are only ever added to,
    never removed: ``--depth quick --deep`` still runs the deep review.
    Returns ``(deep, no_llm, taint)``.
    """
    if depth is None:
        return deep, no_llm, taint
    d = depth.strip().lower()
    if d not in DEPTHS:
        raise ValueError(f"Unknown depth {depth!r} — use quick, standard or deep.")
    if d == "quick":
        no_llm = no_llm or not (deep or taint)
    elif d == "deep":
        deep, taint = True, True
    return deep, no_llm, taint


def _do_scan(target: str, deep: bool, depth: str | None, no_llm: bool, taint: bool = False,
             policy: str | None = None) -> ScanResult:
    from argus.sbom import collect_packages
    from argus.scanner import (
        agent_config, ai_directives, api_routes, cicd, data_rules, dependencies, iac, image_cve, ingestion, licenses, model_files, packages, rules_builtin,
        secrets, semgrep_runner, supplychain,
    )

    try:
        deep, no_llm, taint = apply_depth(depth, deep=deep, no_llm=no_llm, taint=taint)
    except ValueError as exc:
        out.error(str(exc))
        raise typer.Exit(code=1)

    settings = load_settings()
    result = ScanResult(target=target, phase="scan")

    # 1) Ingestion -------------------------------------------------------------
    out.step("Ingesting target…")
    _stream_event("system", "Ingesting target…", "ok")
    ingested = None
    try:
        ingested = ingestion.ingest(target)
    except FileNotFoundError as exc:
        out.error(str(exc))
        _stream_event("system", str(exc), "crit")
        raise typer.Exit(code=1)
    except Exception as exc:  # clone failures etc.
        out.error(f"Ingestion failed: {exc}")
        _stream_event("system", f"Ingestion failed: {exc}", "crit")
        raise typer.Exit(code=1)

    root = ingested.root
    result.codebase_map = ingested.map
    out.codebase_summary(result)

    from argus.layers import coverage, layer_of, survey

    def stage(text: str, layer: str) -> None:
        """Announce the next check, and what the ones before it have found."""
        out.step(text)
        found: dict[str, int] = {}
        for f in result.findings:
            found[layer_of(f)] = found.get(layer_of(f), 0) + 1
        _stream_event("system", text, "ok", kind="stage", layer=layer, found=found)

    try:
        manifests = result.codebase_map.dependency_manifests if result.codebase_map else []
        # Package inventory: sizes the dependencies layer, and `argus report
        # --format sbom` exports it later.
        result.sbom_components = collect_packages(root, manifests)
        result.layers = coverage(survey(root), len(result.sbom_components))
        _stream_event("system", f"Found {len(result.layers)} kind(s) of place to check.", "ok",
                      kind="layers", layers=result.layers)

        # 2) Built-in rules ----------------------------------------------------
        stage("Running built-in code rules…", "source")
        result.extend(rules_builtin.scan_rules(root))

        # 2b) API routes that don't check who is asking -----------------------
        stage("Checking your API routes for missing login and ownership checks…", "source")
        result.extend(api_routes.scan_api_routes(root))

        # 3) Semgrep (optional) -----------------------------------------------
        stage("Running Semgrep (if available)…", "source")
        sg_findings, sg_note = semgrep_runner.run_semgrep(root)
        result.extend(sg_findings)
        if sg_note:
            out.info(sg_note)

        # 4) Dependency audit --------------------------------------------------
        stage("Auditing dependencies…", "deps")
        dep_findings, dep_notes = dependencies.audit_dependencies(root)
        result.extend(dep_findings)
        for note in dep_notes:
            out.info(note)

        # 4b) Supply-chain manifest analysis ------------------------------------
        stage("Checking dependency manifests for supply-chain risk…", "deps")
        sc_findings, sc_notes = supplychain.audit_supply_chain(root, manifests)
        result.extend(sc_findings)
        for note in sc_notes:
            out.info(note)

        # 4b2) Known malware and names missing from the public registry -------
        stage("Checking packages against known malware…", "deps")
        pkg_findings, pkg_notes = packages.scan_packages(root, manifests)
        result.extend(pkg_findings)
        for note in pkg_notes:
            out.info(note)

        # 4b3) License policy ([licenses] in .argus-policy.toml) ------------
        lic_policy = _license_policy(root, policy)
        if lic_policy.active:
            stage("Checking dependency licenses against your policy…", "deps")
            lic_findings, lic_notes = licenses.scan_licenses(root, manifests, lic_policy)
            result.extend(lic_findings)
            for note in lic_notes:
                out.info(note)

        # 4d) IaC misconfig (Dockerfiles / compose) ----------------------------
        stage("Checking container/IaC config…", "container")
        iac_findings, _ = iac.scan_iac(root)
        result.extend(iac_findings)

        # 4d1) GitHub Actions workflows ---------------------------------------
        stage("Checking CI workflows…", "pipeline")
        result.extend(cicd.scan_cicd(root))

        # 4d1b) Supabase / Firebase access rules --------------------------------
        stage("Checking who can reach your data (Supabase, Firebase)…", "source")
        result.extend(data_rules.scan_data_rules(root))

        # 4d2) Committed model files that run code when loaded ----------------
        stage("Checking committed model files…", "models")
        result.extend(model_files.scan_model_files(root))

        # 4e) Base-image OS CVEs (Trivy, if installed) -------------------------
        img_findings, img_notes = image_cve.scan_container_images(root)
        result.extend(img_findings)
        for note in img_notes:
            out.info(note)

        # 5) Secret detection --------------------------------------------------
        stage("Scanning for secrets (regex + entropy)…", "source")
        result.extend(secrets.scan_secrets(root))

        # 6) Git history -------------------------------------------------------
        stage("Scanning git history for leaked secrets…", "source")
        result.extend(secrets.scan_git_history(root))

        # 6b) Hidden / AI-directed instructions -----------------------------------
        # Runs before the LLM layer on purpose: these are exactly the comments
        # that try to talk an AI reviewer out of a real finding.
        stage("Checking for hidden or AI-directed instructions…", "source")
        result.extend(ai_directives.scan_ai_directives(root))

        # 6c) Editor / AI-assistant config that runs code or holds secrets ------
        stage("Checking editor and AI-assistant config…", "tools")
        result.extend(agent_config.scan_agent_config(root))

        # 7) LLM reasoning -----------------------------------------------------
        if not no_llm:
            _stream_event(
                "system",
                f"LLM reasoning over {len(result.findings)} finding(s) — this step can take a "
                "while on a local model, especially for a large codebase.",
                "ok", kind="stage", layer="ai",
            )
            _run_llm(settings, root, result, deep, taint)
            _note_ai_cost(result)
        else:
            out.info("LLM layer skipped (quick depth)." if (depth or "").strip().lower() == "quick"
                     else "LLM layer skipped (--no-llm).")

    finally:
        if ingested and ingested.cleanup:
            shutil.rmtree(root, ignore_errors=True)

    _stream_event("system", f"Static scan complete — {len(result.findings)} finding(s).", "ok")

    result.finished_at = time.time()
    return result


def _limit_note(provider) -> str:
    """What a paid model may cost, said before it is asked anything."""
    from argus.llm.spend import current, plain_limit

    run = current()
    return "" if provider.name == "local" or run is None else f", {plain_limit(run.limit)}"


def _note_ai_cost(result: ScanResult) -> None:
    """Put what the paid model cost in the result, and say so."""
    from argus.llm import spend

    run = spend.current()
    if run is None or not (run.calls or run.stopped) or result.ai_cost == run.to_dict():
        return
    result.ai_cost = run.to_dict()
    of = "" if run.limit is None else f" of your ${run.limit:.2f} limit"
    out.info(f"The AI model cost about ${run.spent:.2f}{of}.")
    msg = f"The AI stopped at your spending limit of ${run.limit or 0:.2f}, so it didn't look at everything."
    if run.stopped and msg not in result.errors:
        out.warn(f"{msg} To raise it: argus config --ai-limit 5")
        _stream_event("system", msg, "high")
        result.errors.append(msg)


def _run_llm(settings, root: Path, result: ScanResult, deep: bool, taint: bool = False) -> None:
    from argus.llm.provider import get_provider
    from argus.llm.reasoning import enrich_findings, freeform_review, taint_trace

    def on_switch(old, new, exc) -> None:
        msg = f"{old.name} ({old.model}) keeps failing — switching to {new.name} ({new.model})."
        out.warn(msg)
        _stream_event("system", msg, "high")
        result.errors.append(f"LLM fallback: {old.name} failed ({exc}); continued on {new.name}.")

    provider = get_provider(settings, on_switch=on_switch)
    if provider is None:
        out.warn("No LLM provider available — keeping raw deterministic findings.")
        return
    result.llm_provider = f"{provider.name}:{provider.model}"
    out.step(f"LLM reasoning via [bold]{provider.name}[/] ({provider.model}){_limit_note(provider)}…")

    if result.findings:
        with out.progress() as prog:
            task = prog.add_task("enriching findings", total=len(result.findings[:40]) or 1)

            def cb(done: int, total: int) -> None:
                prog.update(task, completed=done, total=total)
                # The Rich progress bar only exists for a human at a terminal.
                # The desktop app reads the sentinel event stream instead, and
                # without this it saw the "LLM reasoning over N finding(s)" line
                # and then *nothing* for the minutes-to-tens-of-minutes this
                # loop takes on a local model — one sequential call per finding,
                # indistinguishable from a hang. (Safe to interleave: the raw
                # write only happens under ARGUS_EVENT_STREAM=1, where stdout is
                # a pipe and Rich has already disabled its live animation.)
                _stream_event("system", f"Reasoning over finding {done} of {total}…", "ok",
                              kind="progress", done=done, total=total)

            enriched, dropped = enrich_findings(provider, root, result.findings, on_progress=cb)
        result.findings = enriched
        if dropped:
            out.info(f"LLM judged {dropped} finding(s) false positives — kept as INFO, marked 'dismissed by AI' for review.")
            _stream_event("system", f"AI judged {dropped} finding(s) false positive(s) — kept as INFO for review.", "ok")

    if deep and result.codebase_map and result.codebase_map.high_risk_files:
        out.step("Deep review of high-risk files…")
        _stream_event("system", "Deep review of high-risk files…", "ok")

        def deep_cb(done: int, total: int) -> None:
            _stream_event("system", f"Deep review — file {done} of {total}…", "ok")

        extra = freeform_review(
            provider, root, result.codebase_map.high_risk_files, on_progress=deep_cb
        )
        if extra:
            result.extend(extra)
            out.success(f"Deep review surfaced {len(extra)} additional finding(s).")
            _stream_event("system", f"Deep review surfaced {len(extra)} additional finding(s).", "ok")

    if taint and result.codebase_map and result.codebase_map.high_risk_files:
        out.step("Tracing taint flows (source → sink) in high-risk files…")
        _stream_event("system", "Tracing taint flows (source → sink)…", "ok")

        def taint_cb(done: int, total: int) -> None:
            _stream_event("system", f"Taint trace — file {done} of {total}…", "ok")

        tainted = taint_trace(
            provider, root, result.codebase_map.high_risk_files, on_progress=taint_cb
        )
        if tainted:
            result.extend(tainted)
            out.success(f"Taint tracing confirmed {len(tainted)} complete source-to-sink flow(s).")
            _stream_event(
                "system",
                f"Taint tracing confirmed {len(tainted)} source-to-sink flow(s).",
                "ok",
            )


def run_scan(
    target: str,
    *,
    deep: bool = False,
    depth: str | None = None,
    no_llm: bool = False,
    taint: bool = False,
    export_format: str | None = None,
    fail_on: str | None = None,
    policy: str | None = None,
    diff_base: str | None = None,
    baseline: str | None = None,
    write_baseline: str | None = None,
    gate: bool = True,
) -> ScanResult:
    from argus.state import save_result
    from argus.suppressions import apply_suppressions

    out.banner()
    out.rule(f"STATIC SCAN — {target}")
    result = _do_scan(target, deep=deep, depth=depth, no_llm=no_llm, taint=taint, policy=policy)
    result.findings, suppressed_count = apply_suppressions(target, result.findings)
    if suppressed_count:
        out.info(f"{suppressed_count} finding(s) suppressed (ignored) — "
                  f"run [bold]argus suppressions {target}[/] to review.")

    # --write-baseline snapshots the *whole* current finding set as accepted and
    # exits — it's an adoption one-shot, not a scan you gate on.
    if write_baseline:
        from argus.baseline import write_baseline as _write_baseline
        count = _write_baseline(Path(write_baseline).expanduser(), result.findings)
        out.success(f"Baseline written → [bold]{write_baseline}[/] "
                    f"({count} finding signature(s) recorded as accepted).")
        out.info("Future scans with [bold]--baseline[/] this file will report only new findings.")
        return result

    if baseline:
        _filter_to_baseline(baseline, result)

    if diff_base:
        _filter_to_changed_files(target, result, diff_base)

    out.risk_panel(result)
    out.findings_table(result, limit=25)
    if len(result.findings) > 25:
        out.info(f"…and {len(result.findings) - 25} more. Export a report to see all.")

    save_result(result)
    _maybe_notify(result)

    if export_format:
        _export(result, export_format, None)

    out.console.print()
    out.info("Run [bold]argus attack --url <running-app>[/] to actively exploit these findings.")

    # CI gating (policy / --fail-on). Skipped when ``gate`` is False — e.g.
    # `argus audit` runs a scan as its Phase 1 but shouldn't abort the whole
    # audit before Phase 2 just because an auto-discovered policy would fail.
    if gate:
        # A policy file supersedes --fail-on (finer-grained gate). If neither is
        # given, an .argus-policy.toml sitting in a local target dir is auto-applied.
        if policy or fail_on is None:
            if _maybe_gate_on_policy(target, result, policy):
                return result
        _maybe_fail(result, fail_on)
    return result


def parse_targets_file(path: str) -> list[str]:
    """One target per line; blank lines and ``#``-prefixed comments ignored."""
    lines = Path(path).expanduser().read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]


def run_scan_batch(
    targets_file: str,
    *,
    deep: bool = False,
    depth: str | None = None,
    no_llm: bool = False,
    taint: bool = False,
    export_format: str | None = None,
    fail_on: str | None = None,
) -> list[ScanResult]:
    """Scan every target listed in ``targets_file``, one Phase-1 run each.

    A single bad target (a typo'd path, an unreachable repo URL) doesn't
    abort the whole batch — it's recorded as an error row in the summary and
    scanning continues. Gating (``--fail-on``) is deferred until every target
    has been scanned, so the aggregate table is the CI signal, not a
    first-target failure that hides everything after it. ``--policy``
    per-target gating isn't supported in batch mode — different targets
    plausibly have different policy files at their own root, which
    ``--fail-on``'s single severity threshold sidesteps entirely.
    """
    targets = parse_targets_file(targets_file)
    if not targets:
        out.error(f"No targets found in {targets_file!r} (blank file, or every line was a comment).")
        raise typer.Exit(code=1)

    out.banner()
    out.rule(f"BATCH SCAN — {len(targets)} target(s)")

    results: list[tuple[str, ScanResult | None, str | None]] = []
    for i, target in enumerate(targets, 1):
        out.console.print()
        out.step(f"[{i}/{len(targets)}] {target}")
        try:
            result = run_scan(
                target, deep=deep, depth=depth, no_llm=no_llm, taint=taint,
                export_format=export_format, gate=False,
            )
            results.append((target, result, None))
        except typer.Exit:
            # run_scan already printed the real reason via out.error() before
            # exiting (bad path, gate failure, etc.) — nothing more to add.
            results.append((target, None, "scan aborted — see log above"))
        except Exception as exc:  # noqa: BLE001 — one bad target must not sink the batch
            out.error(f"{target}: {exc}")
            results.append((target, None, str(exc)))

    out.console.print()
    out.rule("BATCH SUMMARY")
    table_rows = []
    for target, result, error in results:
        if error is not None:
            table_rows.append((target, "ERROR", error, 0))
        else:
            table_rows.append((target, result.risk_band, f"{result.risk_score}/100", len(result.findings)))
    out.batch_summary_table(table_rows)

    if fail_on:
        from argus.models import Severity

        threshold = Severity.coerce(fail_on)
        failing = [
            target for target, result, error in results
            if result is not None and any(f.severity.rank >= threshold.rank for f in result.findings)
        ]
        errored = [target for target, _r, error in results if error is not None]
        if failing or errored:
            if failing:
                out.error(f"{len(failing)} target(s) have a finding at/above {fail_on.upper()}: "
                          f"{', '.join(failing)}")
            if errored:
                out.error(f"{len(errored)} target(s) failed to scan: {', '.join(errored)}")
            raise typer.Exit(code=2)

    return [r for _t, r, _e in results if r is not None]


def _filter_to_changed_files(target: str, result: ScanResult, diff_base: str) -> None:
    """Keep only findings in files changed vs ``diff_base`` (PR-gate model).

    Findings with no file (Phase-2/HTTP findings don't apply to a static scan,
    but dependency/IaC findings do carry a file) are dropped when they're not
    on a changed path. A git failure is fatal here — the user explicitly asked
    to gate on a diff, so silently scanning everything would be misleading."""
    from argus.gitutil import GitError, changed_files

    try:
        changed = changed_files(Path(target).expanduser(), diff_base)
    except GitError as exc:
        out.error(str(exc))
        raise typer.Exit(code=1)

    before = len(result.findings)
    kept = [f for f in result.findings if f.file and f.file.replace("\\", "/") in changed]
    result.findings = kept
    result._seen = {f.dedup_key(): f for f in kept}
    out.info(f"Diff-aware ({diff_base}): {len(kept)} of {before} finding(s) are in the "
             f"{len(changed)} changed file(s); the rest were pre-existing.")


def _filter_to_baseline(baseline_path: str, result: ScanResult) -> None:
    """Keep only findings absent from the baseline (adoption model). Unlike a
    diff gate, a missing/empty baseline file isn't fatal — treat it as "nothing
    accepted yet" so a first run surfaces everything rather than erroring."""
    from argus.baseline import filter_new, load_baseline

    path = Path(baseline_path).expanduser()
    if not path.is_file():
        out.warn(f"Baseline file not found ({path}) — reporting all findings. "
                 f"Create one with [bold]--write-baseline {baseline_path}[/].")
        return
    baseline = load_baseline(path)
    before = len(result.findings)
    kept, baselined = filter_new(result.findings, baseline)
    result.findings = kept
    result._seen = {f.dedup_key(): f for f in kept}
    out.info(f"Baseline ({path.name}): {baselined} of {before} finding(s) were already "
             f"accepted; {len(kept)} new.")


def _license_policy(root: Path, policy_path: str | None):
    """The [licenses] table of the explicit policy file, or of the target's own
    .argus-policy.toml. A malformed file is reported by the policy gate later."""
    from argus.policy import DEFAULT_POLICY_FILENAME
    from argus.scanner.licenses import LicensePolicy, parse_license_policy

    try:
        import tomllib
    except ModuleNotFoundError:  # pragma: no cover - 3.10
        import tomli as tomllib  # type: ignore
    path = Path(policy_path).expanduser() if policy_path else root / DEFAULT_POLICY_FILENAME
    try:
        return parse_license_policy(tomllib.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return LicensePolicy()


def _maybe_gate_on_policy(target: str, result: ScanResult, policy_path: str | None) -> bool:
    """Evaluate a policy file if one applies. Returns True if a policy was
    applied (so the caller skips the coarse --fail-on gate)."""
    from argus.policy import PolicyError, evaluate, find_default_policy, load_policy

    resolved: Path | None
    if policy_path:
        resolved = Path(policy_path).expanduser()
        if not resolved.is_file():
            out.error(f"Policy file not found: {resolved}")
            raise typer.Exit(code=1)
    else:
        resolved = find_default_policy(target)
        if resolved is None:
            return False

    try:
        pol = load_policy(resolved)
    except PolicyError as exc:
        out.error(str(exc))
        raise typer.Exit(code=1)

    outcome = evaluate(pol, result.findings)
    out.console.print()
    out.info(f"Policy [bold]{resolved.name}[/]: "
             f"{len(outcome.failing)} fail · {len(outcome.warning)} warn · {len(outcome.ignored)} ignore")
    if outcome.should_fail:
        out.error(f"{len(outcome.failing)} finding(s) violate the fail policy:")
        for f in outcome.failing[:10]:
            out.console.print(f"  [dark_orange3]✗[/] {f.severity.value} · {f.title} ({f.location})")
        raise typer.Exit(code=2)
    return True


def _maybe_notify(result: ScanResult) -> None:
    """Best-effort webhook notification — never let a notification failure
    surface as a scan failure; just note it and move on."""
    from argus.notify import notify_scan_complete

    settings = load_settings()
    if not settings.webhook_url:
        return
    if not notify_scan_complete(settings.webhook_url, result):
        out.warn("Webhook notification failed to send (scan itself is unaffected).")


def _maybe_fail(result: ScanResult, fail_on: str | None) -> None:
    """Exit non-zero when a finding meets/exceeds the --fail-on severity (for CI)."""
    if not fail_on:
        return
    from argus.models import Severity

    threshold = Severity.coerce(fail_on)
    worst = [f for f in result.findings if f.severity.rank >= threshold.rank]
    if worst:
        out.error(
            f"{len(worst)} finding(s) at or above {threshold.value} "
            f"(--fail-on {fail_on.lower()}) — failing."
        )
        raise typer.Exit(code=2)


def _default_output_dir(target: str, fallback: str) -> str:
    """Where a report lands when the caller didn't pass --output.

    ``settings.output_dir`` ("./argus-report") is relative to whatever the
    shell's cwd happens to be — fine when you're scanning the directory
    you're standing in, but scanning some *other* local path from an
    unrelated cwd silently drops the report there instead of anywhere near
    the thing that was actually scanned. If the target is a local directory
    that exists, write next to it; otherwise (a repo URL, or a path that no
    longer exists post-scan) fall back to the configured default.
    """
    target_path = Path(target).expanduser()
    if target_path.is_dir():
        return str(target_path / "argus-report")
    if target_path.is_file():
        return str(target_path.parent / "argus-report")
    return fallback


def _export(result: ScanResult, fmt: str, output: str | None) -> Path:
    from argus.report import export

    settings = load_settings()
    fmt = (fmt or settings.default_format).lower()
    if fmt not in REPORT_FORMATS and fmt != "md":
        out.error(f"Unknown format '{fmt}'. Choose from: {', '.join(REPORT_FORMATS)}")
        raise typer.Exit(code=1)
    output_dir = output or _default_output_dir(result.target, settings.output_dir)
    path = export(result, fmt, output_dir)
    if fmt == "pdf" and path.suffix != ".pdf":
        out.warn(
            "PDF generation needs weasyprint (pip install weasyprint) — "
            "wrote an HTML report instead."
        )
    out.success(f"Report written → [bold]{path}[/]")
    return path


def export_last(fmt: str = "html", output: str | None = None) -> None:
    from argus.state import load_result

    result = load_result()
    if result is None:
        out.error("No previous scan found. Run [bold]argus scan <target>[/] first.")
        raise typer.Exit(code=1)
    _export(result, fmt, output)


def run_pr_comment() -> None:
    """Post the last scan's findings as inline GitHub PR review comments.

    Meant to run right after `argus scan --diff-base <base>` in a GitHub Actions
    `pull_request` job — reuses that scan's already-persisted result rather than
    re-scanning. A no-op (exit 0) outside a PR context (push event, local run,
    no token) so it's always safe to add to a workflow unconditionally.
    """
    import asyncio

    from argus.prcomments import context_from_env, post_review_comments
    from argus.state import load_result

    ctx = context_from_env()
    if ctx is None:
        out.info("Not running in a GitHub PR context — skipping PR comments.")
        return

    result = load_result()
    if result is None or not result.findings:
        out.info("No findings to comment on.")
        return

    out.step(f"Posting inline PR review comments to {ctx.owner}/{ctx.repo}#{ctx.pr_number}…")
    outcome = asyncio.run(post_review_comments(ctx, result.findings))
    out.success(
        f"Posted {outcome.posted} comment(s) "
        f"({outcome.skipped_duplicate} already posted, "
        f"{outcome.skipped_not_in_diff} not on a diff line, "
        f"{outcome.skipped_no_location} with no file/line)."
    )
    for err in outcome.errors:
        out.warn(f"Could not post comment: {err}")


def run_attack(
    target: str | None = None,
    url: str | None = None,
    agents: str | None = None,
    *,
    auth: str | None = None,
    auth_b: str | None = None,
    api_spec: str | None = None,
    max_requests: int | None = None,
    rate_limit: float | None = None,
    request_log_path: str | None = None,
    assume_authorized: bool = False,
    banner: bool = True,
    scan: ScanResult | None = None,
) -> ScanResult | None:
    """Attack a running app. ``scan`` is the code-reading half of a full audit:
    its findings are kept in the result, and proven attacks are traced to them."""
    from argus import trace
    from argus.auth import AuthError, load_auth
    from argus.layers import coverage, layer_of, layers_for, reach_of
    from argus.llm.orchestrator import run_attack_sync
    from argus.llm.provider import get_provider
    from argus.sandbox.docker_manager import Sandbox, SandboxError, availability_note, docker_available
    from argus.state import load_result, save_result

    # Resolve the authenticated session(s) up front so a bad config fails fast.
    # ``auth`` (identity A) also auto-discovers .argus-auth.toml; ``auth_b`` (a
    # second identity for BOLA/BFLA testing) is explicit-only.
    try:
        auth_cfg = load_auth(auth)
        auth_b_cfg = load_auth(auth_b, auto=False)
    except AuthError as exc:
        out.banner() if banner else None
        out.error(str(exc))
        raise typer.Exit(code=1)

    if banner:
        out.banner()
    out.rule("ATTACK AGENT")

    base_url = url
    if base_url and _looks_like_git_remote(base_url):
        # Guards an explicit `--url`/GUI "running app URL" too, not just the
        # implicit target-as-URL fallback below — a git remote is never a
        # sensible attack target regardless of which field it arrived through.
        out.error(
            f"{base_url!r} looks like a git remote, not a running app — Phase 2 sends real "
            "HTTP requests and needs an already-running instance's URL, not a clone URL."
        )
        _stream_event(
            "system",
            f"Refused to attack {base_url!r} directly — it's a git remote URL, not a running app.",
            "crit",
        )
        raise typer.Exit(code=1)
    sandbox: Sandbox | None = None
    # `target` is normally a repo to spin up in a Docker sandbox — but if it's
    # already a URL, treat it as an already-running app instead of trying to
    # Docker-sandbox a URL string as though it were a repo path. Skips the
    # Docker requirement entirely for this case.
    #
    # A `.git`-suffixed / `git@`/`ssh://` remote is explicitly excluded here:
    # it's a clone target, not a running app to send HTTP requests at. Without
    # this exclusion, an `https://github.com/user/repo.git` target got treated
    # as `base_url` and the swarm sent real attack traffic straight at
    # github.com itself — every "finding" was actually GitHub's own server
    # responding to a guessed path (a 301 redirect misread as a confirmed
    # "admin panel", generic 404s misread as "exposed backup files"), nothing
    # to do with the target repo's actual application security.
    if not base_url and target and re.match(r"^https?://", target, re.IGNORECASE) and not _looks_like_git_remote(target):
        base_url = target
        target = None

    if not base_url and target and _looks_like_git_remote(target):
        out.error(
            f"{target!r} looks like a git remote, not a running app or a local checkout — "
            "Phase 2 sends real HTTP requests and needs something to send them at. Use "
            "[bold]--url http://your-running-app[/] for an already-running instance, or "
            "point Phase 2 at a local path to a cloned copy of the repo."
        )
        _stream_event(
            "system",
            f"Refused to attack {target!r} directly — it's a git remote URL, not a running "
            "app. Use --url for an already-running instance instead.",
            "crit",
        )
        raise typer.Exit(code=1)

    # Resolving the LLM provider makes a real network round-trip for a local
    # (Ollama) provider (get_provider calls provider.available()), observed
    # elsewhere in this codebase to take 2+ seconds — so this is deliberately
    # NOT resolved unconditionally up front. `_ensure_provider()` resolves (and
    # caches) it lazily: only the Sandbox path below actually needs it before
    # the authorization prompt (to hand to the LLM-driven Dockerfile
    # fallback); a plain `--url` attack never touches Sandbox and shouldn't
    # pay that cost before its own authorization prompt. Whichever branch
    # resolves it first, the other reuses the cached value — never queried
    # twice.
    provider = None
    provider_resolved = False

    def _ensure_provider():
        nonlocal provider, provider_resolved
        if not provider_resolved:
            provider = get_provider(load_settings())
            provider_resolved = True
        return provider

    if not base_url:
        if not target:
            out.error("Provide --url of a running app (or a target repo once Docker is set up).")
            raise typer.Exit(code=1)
        if not docker_available():
            out.warn("Attacking a repo requires spinning it up in a sandbox.")
            out.info(availability_note())
            out.info("For now, start the app yourself and run: "
                     "[bold]argus attack --url http://localhost:PORT[/]")
            _stream_event(
                "system",
                "Phase 2 needs Docker to sandbox the target automatically, and Docker isn't "
                "available — point Argus at an already-running app's URL instead.",
                "crit",
            )
            raise typer.Exit(code=1)

        out.step("Spinning up the target in a Docker sandbox…")
        _stream_event("system", "Spinning up the target in a Docker sandbox…", "ok")
        sandbox = Sandbox(Path(target).expanduser().resolve(), llm_provider=_ensure_provider())
        try:
            base_url = sandbox.start()
        except SandboxError as exc:
            out.error(str(exc))
            _stream_event("system", f"Sandbox failed to start: {exc}", "crit")
            raise typer.Exit(code=1)
        out.success(f"Sandbox reachable at [bold]{base_url}[/]")
        _stream_event("system", f"Sandbox reachable at {base_url}", "ok")

    from argus.authorization import confirm_authorization

    if not confirm_authorization(base_url, assume_yes=assume_authorized):
        out.error(
            f"Not authorized to attack {base_url!r}. Only run Phase 2 against systems you "
            "own or are explicitly authorized to test — confirm interactively, or pass "
            "--yes-i-am-authorized for CI/non-interactive use."
        )
        _stream_event("system", "Attack refused — authorization not confirmed.", "crit")
        raise typer.Exit(code=1)

    try:
        requested = [a.strip().lower() for a in agents.split(",")] if agents else None
        if requested:
            from argus.llm.orchestrator import resolve_agent_name

            unknown = [a for a in requested if resolve_agent_name(a) is None]
            if unknown:
                out.warn(f"No agent by that name (ignored): {', '.join(unknown)}")
                _stream_event("system", f"Unknown agent(s) ignored: {', '.join(unknown)}", "high")

        # Bias agent order using the last scan's findings, if any.
        prior = load_result()
        prior_findings = prior.findings if prior else []

        # Resolves now if the sandbox branch above didn't already (a plain
        # --url attack reaches this as its first resolution) — enables
        # provider-gated agents (BusinessLogicAgent) without requiring one;
        # raw HTTP agents ignore it entirely.
        provider = _ensure_provider()
        if provider is not None:
            out.info(f"LLM provider available: [bold]{provider.name}[/] ({provider.model}){_limit_note(provider)} — "
                     "business-logic reasoning enabled.")

        out.step(f"Target: [bold]{base_url}[/]")
        out.step("Deploying agents… (ReconBot first)")

        # With the code at hand, a proven attack can be traced to the line that
        # let it in. A plain --url attack has no code, so nothing is traced.
        code_root = Path(target).expanduser() if target else None
        routes = trace.index_routes(code_root) if code_root and code_root.is_dir() else []
        static = scan.findings if scan else []
        layers = [layer for layer in (scan.layers if scan else []) if layer["id"] != "app"]
        _stream_event("system", "Attack phase started.", "ok", kind="attack",
                      url=base_url, layers=coverage({"app": 1}) + layers, traceable=bool(routes))

        def progress(kind: str, data: dict) -> None:
            if kind == "requests" and os.environ.get("ARGUS_EVENT_STREAM") != "1":
                return
            f = data.pop("finding", None)
            text = {"agent-start": "started", "agent-finish": "finished"}.get(kind, kind)
            if f is not None:
                trace.apply_trace(f, routes, static)
                text = f.title
                data.update(id=f.id, title=f.title, severity=f.severity.value,
                            confirmed=f.confirmed, endpoint=f.endpoint, layer=layer_of(f),
                            reach=reach_of(f), source=f.metadata.get("source"))
            _stream_event(data.pop("agent", None) or "system", text, "ok", kind=kind, **data)

        def feed(agent: str, text: str, sev: str) -> None:
            _stream_event(agent, text, sev)
            if sev == "crit":
                out.console.print(f"  [dark_orange3]\\[{agent}][/] [bold red]✓ {text}[/]")
            else:
                out.console.print(f"  [dark_orange3]\\[{agent}][/] [grey58]{text}[/]")

        # The surface inventory is keyed on the logical target (repo path or
        # URL), not the ephemeral sandbox port — same key `save_result` reports.
        from argus.surface import load_surface, save_surface
        # An audit given both a repo and a running app is about the repo.
        surface_key = target if sandbox or (scan and target) else base_url
        seed = load_surface(surface_key) if surface_key else []
        if seed:
            out.info(f"Seeding {len(seed)} endpoint(s) from previous scans of this target.")

        # Seed from an API spec (OpenAPI/Swagger/Postman/GraphQL), if provided.
        if api_spec:
            from argus.apispec import ApiSpecError, load_endpoints

            try:
                spec_eps, note = load_endpoints(api_spec, base_url)
            except ApiSpecError as exc:
                out.error(str(exc))
                raise typer.Exit(code=1)
            seed = list(seed) + spec_eps
            out.info(f"API spec ({note}) — the swarm will test the declared surface directly.")

        if auth_cfg is not None:
            out.info("Authenticated session configured — agents will attack the logged-in surface.")
        if auth_b_cfg is not None:
            out.info("Second identity configured — BOLA/BFLA cross-user authorization testing enabled.")

        try:
            findings, reports, endpoints = run_attack_sync(
                base_url, requested_agents=requested, prior_findings=prior_findings,
                provider=provider, on_event=feed, on_progress=progress, seed_endpoints=seed or None,
                auth=auth_cfg, identity_b=auth_b_cfg, max_requests=max_requests,
                rate_limit=rate_limit, request_log_path=request_log_path,
                # sandbox is only set when we spun the target up ourselves in
                # Docker — 127.0.0.1 in a callback URL would mean the
                # container's own loopback there, never reaching back to us.
                callback_advertise_host="host.docker.internal" if sandbox is not None else None,
            )
        except AuthError as exc:
            out.error(f"Authentication failed — aborting attack: {exc}")
            raise typer.Exit(code=1)
        if request_log_path:
            out.success(f"Request log written → [bold]{request_log_path}[/]")
        if surface_key:
            save_surface(surface_key, endpoints)

        # Report the original repo target, not the sandbox's ephemeral localhost
        # port, when Argus spun it up itself — far more meaningful in a report.
        result = ScanResult(target=surface_key, phase="attack")
        result.extend(findings)
        result.agents = [r.to_dict() for r in reports]
        result.layers = coverage({"app": max(1, len(endpoints))}) + layers

        # `run_scan` applies suppressions right after building its result;
        # `run_attack` never did, so a finding marked "ignored" via
        # `argus suppress` kept resurfacing on every subsequent attack/audit,
        # kept counting toward the risk score, and got persisted right back
        # into last_scan.json as if it were never suppressed at all.
        from argus.suppressions import apply_suppressions

        if surface_key:
            result.findings, suppressed_count = apply_suppressions(surface_key, result.findings)
            # Keep the dedup cache in sync with the filtered list — the same
            # pattern run_scan's baseline/diff filters already follow — so a
            # later result.extend() (chain synthesis, right below) can't
            # silently readmit something just suppressed via a stale _seen.
            result._seen = {f.dedup_key(): f for f in result.findings}
            if suppressed_count:
                out.info(f"{suppressed_count} finding(s) suppressed (ignored) — "
                          f"run [bold]argus suppressions {surface_key}[/] to review.")

        # Exploit chaining: surface compound attack paths from the confirmed set.
        from argus.chains import detect_chains
        chains = detect_chains(result.findings)
        if chains:
            result.extend(chains)
            for c in chains:
                out.console.print(f"  [dark_orange3]\\[CHAIN][/] [bold red]⛓ {c.title}[/]")

        if scan is not None:
            _merge_scan(result, scan)
        result.finished_at = time.time()
        _stream_event("system", "Attack phase finished.", "ok", kind="done",
                      layers=layers_for(result))

        out.console.print()
        _attack_summary(reports)
        out.risk_panel(result)
        out.findings_table(result)
        _note_ai_cost(result)
        save_result(result, supersede=scan is not None)
        _maybe_notify(result)
        return result
    finally:
        if sandbox is not None:
            out.step("Tearing down sandbox…")
            sandbox.stop()


def _merge_scan(result: ScanResult, scan: ScanResult) -> None:
    """Fold a full audit's code-reading half into its attack result, so the
    report covers both instead of only whichever phase was saved last."""
    result.phase = "audit"
    result.started_at = scan.started_at
    result.codebase_map = scan.codebase_map
    result.llm_provider = scan.llm_provider
    result.ai_cost = result.ai_cost or scan.ai_cost  # the later one counts the whole run
    result.errors = scan.errors + result.errors
    result.sbom_components = scan.sbom_components
    result.extend(scan.findings)


def _attack_summary(reports) -> None:
    from rich.table import Table

    table = Table(show_header=True, header_style="bold #ff5a2a", border_style="grey30")
    table.add_column("AGENT", style="dark_orange3")
    table.add_column("STATUS")
    table.add_column("REQUESTS", justify="right")
    table.add_column("FINDINGS", justify="right")
    for r in reports:
        style = "bold red" if r.status == "error" else "dark_goldenrod"
        table.add_row(r.agent, f"[{style}]{r.status}[/]", str(r.requests_sent), str(r.findings))
    out.console.print(table)


def run_audit(target: str, fix: bool = False, agents: str | None = None,
              auth: str | None = None, auth_b: str | None = None,
              api_spec: str | None = None, max_requests: int | None = None,
              rate_limit: float | None = None, request_log_path: str | None = None,
              assume_authorized: bool = False, depth: str | None = None,
              url: str | None = None) -> None:
    """Read the code, then attack the app. With ``url`` the app is one you
    already have running; otherwise Argus starts it in a Docker sandbox."""
    from argus.sandbox.docker_manager import docker_available

    out.banner()
    out.rule("FULL AUDIT")
    # gate=False: a full audit is interactive exploration (Phase 1 + Phase 2),
    # not a CI gate — don't let an auto-discovered policy abort it after Phase 1.
    scan = run_scan(target, depth=depth, gate=False)
    out.console.print()

    # A URL-shaped target is already a running app — Phase 2 can attack it
    # directly and never needs Docker at all. Only a bare repo path needs the
    # sandbox, so only gate *that* case on docker_available(); otherwise this
    # outer check blocked Phase 2 even when nothing here required Docker,
    # which is exactly what made an attack on a URL silently do
    # nothing in the desktop app (no event ever streamed to explain why).
    #
    # Excludes a `.git`/`git@`/`ssh://` remote — that's a clone target for
    # Phase 1, not a running app Phase 2 can send HTTP traffic at. run_attack
    # itself now refuses this case with a clear error either way; this just
    # keeps that error consistent (rather than skipping straight past the
    # "needs Docker" messaging as if the target really were attackable).
    target_is_url = bool(
        target and re.match(r"^https?://", target, re.IGNORECASE) and not _looks_like_git_remote(target)
    )
    if url or target_is_url or docker_available():
        run_attack(target=target, url=url, agents=agents, auth=auth, auth_b=auth_b,
                   api_spec=api_spec, max_requests=max_requests,
                   rate_limit=rate_limit, request_log_path=request_log_path,
                   assume_authorized=assume_authorized, banner=False, scan=scan)
    else:
        out.info("Phase 1 complete. Phase 2 needs Docker to sandbox the target automatically — "
                 "point Argus at a running instance instead:")
        out.info("[bold]argus attack --url http://localhost:PORT[/]")
        _stream_event(
            "system",
            "Phase 2 skipped — it needs Docker to sandbox a repo target automatically, and "
            "Docker isn't available. Point Argus at an already-running app's URL instead.",
            "crit",
        )

    if fix:
        out.console.print()
        run_fix(target, apply=False)


def run_fix(target: str, *, apply: bool = False, pr: bool = False) -> None:
    """Generate (and optionally apply) minimal patches for fixable findings.

    Fixable = findings with a ``file`` (Phase-2/HTTP findings have no source file
    to patch). Requires an LLM provider — there's no deterministic way to write a
    correct code patch. Dry-run by default; ``apply=True`` writes patches to disk.

    ``pr=True`` (requires ``apply=True``) commits the applied, reverified fixes
    to a new branch, pushes it, and opens a real GitHub pull request — see
    ``argus/fixpr.py`` for the safety gates (clean working tree, explicit auth).
    """
    from argus.config import load_settings
    from argus.fix import apply_fixes
    from argus.llm.provider import get_provider
    from argus.llm.reasoning import generate_fixes
    from argus.scanner import ingestion

    out.banner()
    out.rule(f"AUTO-FIX — {target}")

    if pr and not apply:
        out.error("--pr requires --apply (a pull request needs the fixes actually applied).")
        raise typer.Exit(code=1)

    repo = None
    if pr:
        from argus.fixpr import PrError, ensure_clean_repo, github_auth_available

        if not github_auth_available():
            out.error(
                "No GitHub authentication found — --pr needs the `gh` CLI logged in "
                "([bold]gh auth login[/]) or a GH_TOKEN/GITHUB_TOKEN environment variable."
            )
            raise typer.Exit(code=1)
        try:
            repo = ensure_clean_repo(Path(target).expanduser())
        except PrError as exc:
            out.error(str(exc))
            raise typer.Exit(code=1)

    result = _do_scan(target, deep=False, depth=None, no_llm=True)
    fixable = [f for f in result.findings if f.file]
    if not fixable:
        out.success("No fixable (file-based) findings.")
        return

    settings = load_settings()
    provider = get_provider(settings)
    if provider is None:
        out.error("No LLM provider configured — fix generation needs one "
                  "(run [bold]argus setup[/] or [bold]argus config --provider ...[/]).")
        raise typer.Exit(code=1)

    # Re-ingest for a root to read/patch: _do_scan already deleted a remote clone.
    try:
        ingested = ingestion.ingest(target)
    except FileNotFoundError as exc:
        out.error(str(exc))
        raise typer.Exit(code=1)

    try:
        if ingested.cleanup and apply:
            out.error(
                "--apply only supports local paths today — a remote clone has nowhere "
                "persistent to write to. Clone the repo locally and run "
                "[bold]argus fix <local-path> --apply[/]."
            )
            raise typer.Exit(code=1)

        out.step(f"Generating fixes via [bold]{provider.name}[/] ({provider.model}){_limit_note(provider)}…")
        with out.progress() as prog:
            task = prog.add_task("generating fixes", total=len(fixable[:20]) or 1)

            def cb(done: int, total: int) -> None:
                prog.update(task, completed=done, total=total)

            fixes = generate_fixes(provider, ingested.root, fixable, on_progress=cb)
        _note_ai_cost(result)

        if not fixes:
            out.warn("No safe, minimal patch could be produced for any finding.")
            return

        applied = apply_fixes(ingested.root, fixes, apply=apply, findings=fixable)
        out.console.print()
        if apply:
            written = [a for a in applied if a.written]
            out.success(f"Applied {len(written)} fix(es).")
            if written:
                _reverify_fixes(target, fixable, written)
            if pr and written:
                _open_fix_pr(repo, ingested.root, written)
            elif pr:
                out.warn("Nothing was written — no pull request to open.")
        else:
            out.info(f"{len(applied)} fix(es) previewed above (dry-run). Re-run with --apply to write them.")
    finally:
        if ingested.cleanup:
            shutil.rmtree(ingested.root, ignore_errors=True)


def _reverify_fixes(target: str, original_findings: list[Finding], written) -> None:
    """Re-scan the patched files and check whether each fix actually closed its
    finding — matching content exactly and not breaking syntax (both already
    checked before writing) proves the patch is *safe*, not that it *worked*.
    """
    from rich.table import Table

    from argus.compare import finding_signature

    by_id = {f.id: f for f in original_findings}
    out.step("Re-scanning to confirm each fix actually closed its finding…")
    fresh = _do_scan(target, deep=False, depth=None, no_llm=True)
    fresh_signatures = {finding_signature(f) for f in fresh.findings}

    table = Table(show_header=True, header_style="bold #ff5a2a", border_style="grey30")
    table.add_column("FILE", style="default")
    table.add_column("FINDING")
    table.add_column("STATUS")
    for fx in written:
        original = by_id.get(fx.finding_id)
        if original is None:
            continue
        closed = finding_signature(original) not in fresh_signatures
        status = "[bold green3]✓ confirmed closed[/]" if closed else "[bold red]⚠ still detected[/]"
        table.add_row(fx.file, original.title, status)
    out.console.print()
    out.console.print(table)


def _open_fix_pr(repo, root: Path, written) -> None:
    """Commit the applied, reverified fixes to a new branch, push it, and open a
    real GitHub pull request. ``repo`` is the pre-validated clean-tree Repo from
    ``ensure_clean_repo`` (called before any patch was applied)."""
    from argus.fixpr import PrError, commit_and_push_fixes, open_pull_request

    out.step("Committing fixes to a new branch and opening a pull request…")
    try:
        base = repo.active_branch.name
        branch = commit_and_push_fixes(repo, written)
    except PrError as exc:
        out.error(str(exc))
        raise typer.Exit(code=1)

    result = open_pull_request(root, branch, base, written)
    if result.url:
        out.success(f"Opened pull request: [bold]{result.url}[/]")
    else:
        out.warn(result.note)
