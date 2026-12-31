"""Try a change on a private copy before anyone saves it.

Matching the file and still parsing shows that a change is safe to write. It
doesn't show that the hole is gone. So the check that found the problem reads a
temporary copy twice, before the change and after it, and the answer is one of:

- ``closes``: the same check found it before and no longer does, and the change
  brought nothing new with it.
- ``open``: the check still finds it.
- ``unproven``: reading the code can't settle it. An attack has to be tried on
  the running app again, an AI review gives no repeatable answer, and so on.

Only the copy is touched, it is deleted afterwards, and none of the project's
code is run.
"""

from __future__ import annotations

import os
import shutil
import tempfile
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

from argus.config.defaults import IGNORE_DIRS
from argus.models import Finding

CLOSES, OPEN, UNPROVEN = "closes", "open", "unproven"
LABELS = {CLOSES: "Closes the hole", OPEN: "Still open", UNPROVEN: "Not proven"}

_MAX_FILES, _MAX_BYTES = 6000, 1_000_000
# What the whole-project checks read. Nothing else is copied, .env files included.
_PROJECT_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".sql", ".rules", ".rules.json", ".toml",
                ".vue", ".svelte", ".astro", ".php", ".java", ".rb")


class TooBig(Exception):
    """The project has more files than the copy may hold."""


def _scanner(detector: str) -> tuple[Callable[[Path], list[Finding]], bool] | None:
    """The check behind a detector, and whether it needs the whole project."""
    from argus.scanner import (
        agent_config, ai_directives, api_routes, cicd, data_rules, iac, rules_builtin, secrets,
    )

    return {
        "rule": (rules_builtin.scan_rules, False),
        "follow": (rules_builtin.scan_rules, False),
        "secrets": (secrets.scan_secrets, False),
        "secrets-entropy": (secrets.scan_secrets, False),
        "cicd": (cicd.scan_cicd, False),
        "iac": (lambda root: iac.scan_iac(root)[0], False),
        "agent-config": (agent_config.scan_agent_config, False),
        "ai-directives": (ai_directives.scan_ai_directives, False),
        "api-routes": (api_routes.scan_api_routes, True),
        "data-rules": (data_rules.scan_data_rules, True),
    }.get(detector.split(":")[0])


def reads(detector: str) -> bool:
    """Whether a check can be repeated just by reading the code."""
    return _scanner(detector) is not None


@contextmanager
def on_copy(root: Path, file: str, detector: str) -> Iterator[Callable[[bytes], list[Finding]]]:
    """A private copy to repeat a check on: call it with what the file should hold."""
    found = _scanner(detector)
    if found is None:
        raise ValueError(detector)
    scan, whole = found
    with tempfile.TemporaryDirectory(prefix="argus-check-", ignore_cleanup_errors=True) as tmp:
        copy = Path(tmp)
        target = (copy / file).resolve()
        if copy.resolve() not in target.parents:
            raise ValueError(file)
        if whole and not _copy_project(Path(root), copy):
            raise TooBig
        target.parent.mkdir(parents=True, exist_ok=True)

        def look(data: bytes) -> list[Finding]:
            target.write_bytes(data)
            return scan(copy)

        yield look


def _answer(state: str, text: str) -> dict:
    return {"state": state, "label": LABELS[state], "text": text}


def _copy_project(root: Path, to: Path) -> bool:
    """Copy the files the project-wide checks read. False when there are too many."""
    count = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS and not (Path(dirpath) / d).is_symlink()]
        for fn in filenames:
            src = Path(dirpath) / fn
            if not fn.lower().endswith(_PROJECT_EXT) or src.is_symlink():
                continue
            try:
                if src.stat().st_size > _MAX_BYTES:
                    continue
                count += 1
                if count > _MAX_FILES:
                    return False
                dst = to / src.relative_to(root)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
            except OSError:
                continue
    return True


def _same(found: list[Finding], f: Finding) -> list[Finding]:
    """Findings of the same kind, in the same file, about the same thing."""
    def about(x: Finding) -> object:
        return x.metadata.get("policy") or x.metadata.get("table") or x.metadata.get("variable")

    return [x for x in found if x.detector == f.detector and x.file == f.file and about(x) == about(f)]


def check_change(root: Path, file: str, before: bytes, after: bytes, f: Finding) -> dict:
    """Whether writing ``after`` over ``file`` would close finding ``f``."""
    if f.endpoint and not f.file:
        return _answer(UNPROVEN, "An attack found this, so only attacking the running app again can show it's gone.")
    if not reads(f.detector or "") or f.file != file:
        return _answer(UNPROVEN, "Argus can't repeat the check that found this just by reading the code. "
                                 "Scan again after saving.")
    try:
        with on_copy(root, file, f.detector) as look:
            old, new = look(before), look(after)
    except TooBig:
        return _answer(UNPROVEN, "The project is too big to check on a copy. Scan again after saving.")
    except Exception:  # a check that trips over the file proves nothing either way
        return _answer(UNPROVEN, "The check couldn't read the changed file. Scan again after saving.")

    was, now = _same(old, f), _same(new, f)
    if not was:
        return _answer(UNPROVEN, "The file no longer shows this problem, so there was nothing to compare. "
                                 "Scan again to refresh the report.")
    routes = {r for x in was for r in x.metadata.get("routes", [])}
    left = [r for x in now for r in x.metadata.get("routes", [])]
    if now and routes and len(left) < len(routes):
        return _answer(OPEN, f"This fixes {len(routes) - len(left)} of {len(routes)} routes. Left to fix: "
                             f"{', '.join(left[:4])}.")
    if len(now) >= len(was):
        return _answer(OPEN, "On a private copy, Argus still finds this after the change.")
    fresh = Counter((x.detector, x.title) for x in new) - Counter((x.detector, x.title) for x in old)
    # One finding can cover several routes, so its title changes as they're fixed.
    worse = [title for detector, title in fresh if detector != f.detector]
    if worse:
        return _answer(UNPROVEN, f"The change closes this one, but Argus then finds something new: {worse[0]}.")
    if f.category == "secret":
        return {**_answer(CLOSES, "The secret is gone from this file. Replace the key too: anyone who saw the old "
                                  "one can still use it."), "more_to_do": True}
    return _answer(CLOSES, "On a private copy, the check that found this no longer does.")
