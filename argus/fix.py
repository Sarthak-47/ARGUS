"""Fix engine: validates and applies LLM-generated unified diffs.

LLM-produced diffs are frequently imprecise about exact line numbers, so rather
than trusting the ``@@ -l,s +l,s @@`` header positions, each hunk's old-content
block is located by an *exact content search* within the target file and replaced
with the new-content block. A hunk that doesn't match exactly once (zero matches,
or more than one — ambiguous) is rejected rather than guessed at: a security tool
must never silently mis-patch code.

Default is dry-run: fixes are printed for review but nothing is written. Pass
``apply=True`` to write them to disk.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from rich.markup import escape

from argus.cli import output as out
from argus.fixcheck import CLOSES, check_change
from argus.llm.reasoning import FixResult
from argus.models import Finding
from argus.patch import PatchError, decode

_HUNK_HEADER = re.compile(r"^@@ -\d+(?:,\d+)? \+\d+(?:,\d+)? @@")
_FILE_HEADER = re.compile(r"^(---|\+\+\+) ")


@dataclass
class AppliedFix:
    """The outcome of validating (and optionally writing) one proposed fix."""

    finding_id: str
    file: str
    explanation: str
    diff: str
    written: bool
    regenerate_prompt: str = ""


def _parse_hunks(diff_text: str) -> list[tuple[list[str], list[str]]]:
    """Split a unified diff into (old_lines, new_lines) pairs, one per hunk."""
    hunks: list[tuple[list[str], list[str]]] = []
    old: list[str] = []
    new: list[str] = []
    in_hunk = False

    def flush() -> None:
        if old or new:
            hunks.append((old[:], new[:]))
        old.clear()
        new.clear()

    for line in diff_text.splitlines():
        if _FILE_HEADER.match(line):
            continue
        if _HUNK_HEADER.match(line):
            flush()
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if line.startswith("-"):
            old.append(line[1:])
        elif line.startswith("+"):
            new.append(line[1:])
        elif line.startswith(" "):
            old.append(line[1:])
            new.append(line[1:])
        elif line == "":
            old.append("")
            new.append("")
    flush()
    return hunks


def apply_diff_to_text(original: str, diff_text: str) -> str | None:
    """Apply a unified diff to ``original`` via exact content matching.

    Returns the patched text, or ``None`` if any hunk's old-content block doesn't
    match exactly one location in the original text (rejected, never guessed).
    """
    hunks = _parse_hunks(diff_text)
    if not hunks:
        return None
    text = original
    for old_lines, new_lines in hunks:
        old_block = "\n".join(old_lines)
        new_block = "\n".join(new_lines)
        if old_block == new_block:
            continue  # no-op hunk
        if not old_block.strip():
            return None  # nothing concrete to anchor an insertion to — refuse to guess
        if text.count(old_block) != 1:
            return None  # zero or ambiguous matches
        text = text.replace(old_block, new_block, 1)
    return text


def _would_break_syntax(filename: str, text: str) -> bool:
    """True if writing ``text`` to a file of this type would leave it unparseable.

    LLM-produced diffs occasionally look like they matched cleanly (the content
    search succeeds) but are still semantically wrong — e.g. a substitution
    written as a bare context line plus an unindented addition, which parses as
    "insert this new line here" rather than "replace the old line with this one"
    and corrupts the file even though every hunk matched. A syntax check is the
    last line of defense: never write a patch that leaves the file broken.
    """
    if filename.endswith(".py"):
        try:
            compile(text, filename, "exec")
        except SyntaxError:
            return True
    return False


def apply_fixes(root: Path, fixes: list[FixResult], *, apply: bool = False,
                findings: list[Finding] | None = None) -> list[AppliedFix]:
    """Preview (default) or write each fix's patch. Returns the fixes that validated.

    With ``findings``, each change is first tried on a private copy, and the
    preview says whether it closes the hole.
    """
    by_id = {f.id: f for f in findings or []}
    results: list[AppliedFix] = []
    for fx in fixes:
        target = root / fx.file
        try:
            raw = target.read_bytes()
            original, eol = decode(raw)
        except OSError:
            out.warn(f"Skipped {fx.file}: could not read the file")
            continue
        except PatchError as exc:
            out.warn(f"Skipped {fx.file}: {exc}")
            continue

        patched = apply_diff_to_text(original, fx.diff)
        if patched is None:
            out.warn(f"Skipped {fx.file}: diff did not match the current file content exactly")
            continue

        if _would_break_syntax(fx.file, patched):
            out.warn(f"Skipped {fx.file}: patch would leave the file with invalid syntax")
            continue

        out.console.print()
        out.step(f"Fix for [bold]{fx.file}[/]: {fx.explanation}")
        out.console.print(fx.diff)
        if finding := by_id.get(fx.finding_id):
            said = check_change(root, fx.file, raw, patched.replace("\n", eol).encode("utf-8"), finding)
            (out.success if said["state"] == CLOSES else out.warn)(f"{said['label']}. {escape(said['text'])}")
        if fx.regenerate_prompt:
            out.console.print()
            out.info("Prefer to have your AI assistant regenerate this instead of applying the diff?")
            out.console.print(f"  [grey58]{fx.regenerate_prompt}[/]")

        written = False
        if apply:
            # Bytes, not write_text: on Windows that would turn every line end into CRLF.
            target.write_bytes(patched.replace("\n", eol).encode("utf-8"))
            out.success(f"Applied → {fx.file}")
            written = True

        results.append(AppliedFix(
            finding_id=fx.finding_id, file=fx.file, explanation=fx.explanation,
            diff=fx.diff, written=written, regenerate_prompt=fx.regenerate_prompt,
        ))
    return results
