"""Implementation of ``argus fix --finding <id>``, ``argus fix --undo`` and ``argus recheck``."""

from __future__ import annotations

import json
import sys

import typer
from rich.markup import escape

from argus.cli import output as out
from argus.patch import PatchError, propose, save, undo as undo_save


def _say(data: dict) -> None:
    # Plain stdout, not the Rich console: one line, never wrapped or coloured.
    sys.stdout.write(json.dumps(data) + "\n")
    sys.stdout.flush()


def run_fix_one(finding: str | None, *, apply: bool = False, undo: bool = False, as_json: bool = False,
                test: bool = False) -> None:
    from argus import prooftest

    try:
        if test:
            done = prooftest.save(finding or "") if apply else prooftest.propose(finding or "")
        else:
            done = undo_save() if undo else save(finding or "") if apply else propose(finding or "")
    except PatchError as exc:
        if as_json:
            _say({"error": str(exc)})
        else:
            out.error(escape(str(exc)))
        raise typer.Exit(code=1)
    if as_json:
        _say(done)
        return
    if test:
        if not apply:
            out.console.print()
            out.step(f"A test for [bold]{escape(done['test'])}[/]")
            out.console.print(escape(done["text"]), highlight=False, soft_wrap=True)
        out.success(f"Saved to {escape(done['test'])}." if apply else escape(done["proof"]))
        out.info(f"Run it with: {escape(done['run'])}")
        out.info(f"It needs {escape(done['needs'])}")
        if not apply:
            out.info(f"Nothing is saved yet. To save exactly this: argus fix --finding {escape(done['finding'])} --test --apply")
    elif undo:
        out.success(f"Put back {escape(done['file'])}.")
        if done.get("test_removed"):
            out.info(f"Its test {escape(done['test_removed'])} is gone too: the hole is open again.")
    elif apply:
        out.success(f"Saved to {escape(done['file'])}. Scan again to confirm the hole is closed; `argus fix --undo` takes it back.")
        if (done.get("check") or {}).get("state") == "closes":
            out.info(f"Keep it closed with a test in your project: argus fix --finding {escape(done['finding'])} --test")
    else:
        out.console.print()
        out.console.print(escape(done["diff"]))
        out.console.print()
        if done["explanation"]:
            out.info(escape(done["explanation"]))
        said = done["check"]
        (out.success if said["state"] == "closes" else out.warn)(f"{said['label']}. {escape(said['text'])}")
        out.info(f"Nothing is saved yet. To save exactly this: argus fix --finding {escape(done['finding'])} --apply")


def run_recheck(file: str, *, root: str, check: str, cwe: str | None, allow: int) -> None:
    from pathlib import Path

    from argus.prooftest import recheck

    code, said = recheck(Path(root), file, check, cwe, allow)
    # Plain text: a test runner prints this when the test fails.
    sys.stdout.buffer.write((said + "\n").encode("utf-8"))
    sys.stdout.flush()
    raise typer.Exit(code=code)
