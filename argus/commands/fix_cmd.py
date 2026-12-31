"""Implementation of ``argus fix --finding <id>`` and ``argus fix --undo``."""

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


def run_fix_one(finding: str | None, *, apply: bool = False, undo: bool = False, as_json: bool = False) -> None:
    try:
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
    if undo:
        out.success(f"Put back {escape(done['file'])}.")
    elif apply:
        out.success(f"Saved to {escape(done['file'])}. Scan again to confirm the hole is closed; `argus fix --undo` takes it back.")
    else:
        out.console.print()
        out.console.print(escape(done["diff"]))
        out.console.print()
        if done["explanation"]:
            out.info(escape(done["explanation"]))
        said = done["check"]
        (out.success if said["state"] == "closes" else out.warn)(f"{said['label']}. {escape(said['text'])}")
        out.info(f"Nothing is saved yet. To save exactly this: argus fix --finding {escape(done['finding'])} --apply")
