"""One finding, one change: write it, look at it, save it, take it back.

``argus fix <path>`` works through a whole repository. This is the version for a
person looking at a single finding, in the desktop app or with
``argus fix --finding <id>``. The model names the lines it wants to replace and
what they become; everything after that is checked here, not trusted:

- the lines it quotes must be the lines in the file,
- the file must still parse if it parsed before,
- nothing is written by proposing, and what gets saved is exactly what was
  shown, so saving is refused if the file changed in between,
- the original bytes are kept, so saving can be undone,
- the change is tried on a private copy first, and the answer says whether it
  closes the hole (see ``argus.fixcheck``).

Lines that hold a secret are blanked before the code is sent to a model.
"""

from __future__ import annotations

import copy
import difflib
import hashlib
import json
import re
from pathlib import Path

from argus.config.settings import config_dir
from argus.models import Finding, ScanResult

_CONTEXT = 30          # lines shown to the model on each side of the finding
_MAX_BYTES = 2_000_000
_HIDDEN = "***hidden***"
_QUOTED = re.compile(r"""(["'`])((?:\\.|(?!\1).){4,})\1""")
_ASSIGNED = re.compile(r"([:=]\s*)(\S{4,}.*)$")


class PatchError(Exception):
    """A reason, in plain words, why there is no change to show or save."""


# --------------------------------------------------------------------------- #
# files
# --------------------------------------------------------------------------- #
def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def decode(raw: bytes) -> tuple[str, str]:
    """Text with ``\\n`` line ends, plus the line end the file really uses.

    Refuses anything that would not come back byte for byte, so saving a change
    never rewrites the rest of the file.
    """
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PatchError("The file is not UTF-8 text, so Argus will not edit it.") from None
    if "\r" not in text:
        return text, "\n"
    plain = text.replace("\r\n", "\n")
    if "\r" in plain or plain.replace("\n", "\r\n") != text:
        raise PatchError("The file mixes two kinds of line ending, so Argus will not edit it.")
    return plain, "\r\n"


def _open(root: Path, file: str) -> tuple[Path, bytes]:
    base = root.resolve()
    path = (base / file).resolve()
    if not path.is_relative_to(base):
        raise PatchError("That file is outside the folder that was scanned.")
    try:
        if path.stat().st_size > _MAX_BYTES:
            raise PatchError("The file is too large to edit safely.")
        return path, path.read_bytes()
    except OSError:
        raise PatchError(f"{file} is not there any more. Scan again.") from None


def parses(filename: str, text: str) -> bool:
    """Whether a file of this type can still be read by whatever uses it."""
    text, name = text.lstrip("\ufeff"), filename.lower()
    try:
        if name.endswith((".py", ".pyi")):
            compile(text, filename, "exec")
        elif name.endswith(".json"):
            json.loads(text)
        elif name.endswith((".yml", ".yaml")):
            import yaml

            list(yaml.compose_all(text, Loader=yaml.SafeLoader))
        elif name.endswith(".toml"):
            try:
                import tomllib
            except ModuleNotFoundError:  # Python 3.10
                return True
            tomllib.loads(text)
    except Exception:  # noqa: BLE001 - each parser raises its own kind
        return False
    return True


_CODE = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".java", ".go", ".rb", ".php", ".cs", ".kt", ".rs", ".swift", ".c", ".cpp")


def _balance(lines: list[str]) -> tuple[int, ...]:
    text = "\n".join(lines)
    return tuple(text.count(a) - text.count(b) for a, b in ("()", "[]", "{}"))


# --------------------------------------------------------------------------- #
# the finding
# --------------------------------------------------------------------------- #
def _find(finding_id: str) -> tuple[ScanResult, Finding]:
    from argus.state import load_result

    result = load_result()
    if result is None:
        raise PatchError("There is no saved scan. Run one first.")
    f = next((f for f in result.findings if f.id == finding_id), None)
    if f is None:
        raise PatchError("That finding is not in the last scan.")
    return result, f


def place(f: Finding) -> tuple[str, int]:
    """The line to change: the finding's own, or the one a proven attack was traced to."""
    src = f.metadata.get("source") or {}
    file, line = (f.file, f.line) if f.file else (src.get("file"), src.get("line"))
    if not file:
        raise PatchError("Argus does not know which line lets this in, so there is nothing to change.")
    return str(file), int(line or 1)


def _root(result: ScanResult) -> Path:
    root = Path(result.target).expanduser()
    if re.match(r"(https?:|git@|ssh:)", result.target) or not root.is_dir():
        raise PatchError("Argus can only change files in a folder on this computer.")
    return root


def _hide(line: str) -> str:
    out = _QUOTED.sub(lambda m: m[1] + _HIDDEN + m[1], line)
    return out if out != line else _ASSIGNED.sub(lambda m: m[1] + _HIDDEN, line)


# --------------------------------------------------------------------------- #
# the change
# --------------------------------------------------------------------------- #
def _dedent_like(new: list[str], old: list[str]) -> list[str]:
    """Put back an indent the model dropped from every line."""
    def pad(lines: list[str]) -> str:
        first = next((ln for ln in lines if ln.strip()), "")
        return first[: len(first) - len(first.lstrip())]

    want = pad(old)
    if want and all(not ln.strip() or not pad([ln]).startswith(want) for ln in new) and not pad(new):
        return [want + ln if ln.strip() else ln for ln in new]
    return new


def _read_answer(answer: object, lines: list[str], shown: dict[int, str]) -> tuple[int, int, list[str]]:
    """(first, last, new lines) from the model's answer, or a PatchError saying what was wrong."""
    if not isinstance(answer, dict):
        raise PatchError("it was not the JSON object asked for.")
    try:
        first, last = int(answer["first_line"]), int(answer["last_line"])
        current, new = str(answer.get("current") or ""), str(answer["replacement"] or "")
    except (KeyError, TypeError, ValueError):
        raise PatchError("first_line, last_line or replacement was missing.") from None

    def same(at: int, want: list[str]) -> bool:
        return all(shown.get(at + i, "\0").strip() == w.strip() for i, w in enumerate(want))

    quoted = current.replace("\r\n", "\n").strip("\n").split("\n")
    if current.strip() and not (last - first + 1 == len(quoted) and same(first, quoted)):
        # The quoted text says what it meant better than its line numbers do.
        spots = [n for n in shown if same(n, quoted)]
        if len(spots) != 1:
            raise PatchError("`current` did not match the lines in the file.")
        first, last = spots[0], spots[0] + len(quoted) - 1
    if first > last or first not in shown or last not in shown:
        raise PatchError("it named lines that were not shown.")

    old = lines[first - 1:last]
    text = new.replace("\r\n", "\n").rstrip("\n")
    after = _dedent_like(text.split("\n"), old) if text.strip() else []
    # A line it copied with the secret blanked out goes back to what it was.
    real = {shown[n].strip(): lines[n - 1] for n in range(first, last + 1) if shown[n] != lines[n - 1]}
    after = [real.get(ln.strip(), ln) if _HIDDEN in ln else ln for ln in after]
    if any(_HIDDEN in ln for ln in after):
        raise PatchError("the new lines still contained a hidden secret.")
    if after == old:
        raise PatchError("the replacement was the same as the current lines.")
    return first, last, after


def _pending() -> Path:
    return config_dir() / "fix.json"


def _backup() -> Path:
    return config_dir() / "fix_original.bin"


def _load() -> dict:
    try:
        data = json.loads(_pending().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _store(data: dict) -> None:
    config_dir().mkdir(parents=True, exist_ok=True)
    _pending().write_text(json.dumps(data), encoding="utf-8")


_SHOWN = ("finding", "file", "line", "before", "after", "diff", "explanation", "check")


def propose(finding_id: str, provider=None) -> dict:
    """Have the model write the change. Nothing in the repository is touched."""
    from argus.llm.prompts import FIX_SYSTEM, build_patch_user
    from argus.llm.provider import LLMError
    from argus.llm.reasoning import _extract_json

    result, f = _find(finding_id)
    root = _root(result)
    file, line = place(f)
    path, raw = _open(root, file)
    text, eol = decode(raw)
    lines = text.split("\n")
    if provider is None:
        from argus.config import load_settings
        from argus.llm.provider import get_provider

        provider = get_provider(load_settings())
        if provider is None:
            raise PatchError("No model is set up. Choose one with `argus setup` or in the app's settings.")

    secret = {q.line for q in result.findings if q.category == "secret" and q.file == file}
    lo, hi = max(1, line - _CONTEXT), min(len(lines), line + _CONTEXT)
    shown = {n: _hide(lines[n - 1]) if n in secret else lines[n - 1] for n in range(lo, hi + 1)}
    context = "\n".join(f"{n}: {t}" for n, t in shown.items())
    if lo > 1:
        # What is already imported, so the change does not lean on a name that isn't there.
        head = [f"{n}: {t}" for n, t in enumerate(lines[: min(lo - 1, 40)], 1)
                if re.match(r"\s*(import|from|const .*require\(|use|using|#include)\b", t)]
        context = "\n".join([*head, "...", context]) if head else context

    about = copy.copy(f)
    about.file, about.line = file, line
    why = ""
    for _ in range(2):
        try:
            res = provider.complete(FIX_SYSTEM, build_patch_user(about.to_dict(), context, why), json_mode=True)
        except LLMError as exc:
            raise PatchError(f"The model did not answer: {exc}") from None
        answer = _extract_json(res.text)
        if isinstance(answer, dict) and answer.get("can_fix") is False:
            said = str(answer.get("explanation") or "").strip()
            raise PatchError(f"The model would not change this on its own. {said}".strip())
        try:
            first, last, after = _read_answer(answer, lines, shown)
            before = lines[first - 1:last]
            new = "\n".join([*lines[: first - 1], *after, *lines[last:]])
            if parses(file, text) and not parses(file, new):
                raise PatchError("the file would no longer parse.")
            if file.lower().endswith(_CODE) and _balance(before) != _balance(after):
                raise PatchError("it left a bracket open or closed one too many.")
        except PatchError as exc:
            why = str(exc)
            continue
        break
    else:
        raise PatchError("The model wrote a change that does not fit this file, twice. Try again, or make the change by hand.")

    done = new.replace("\n", eol).encode("utf-8")
    from argus.fixcheck import check_change

    patch = {
        "check": check_change(root, file, raw, done, f),
        "finding": f.id, "file": file, "line": first, "before": before, "after": after,
        "diff": "\n".join(difflib.unified_diff(lines, new.split("\n"), f"a/{file}", f"b/{file}", lineterm="")),
        "explanation": str(answer.get("explanation") or "").strip(),
        "path": str(path), "was": _sha(raw), "now": _sha(done), "saved": False,
    }
    _store(patch)
    return {k: patch[k] for k in _SHOWN}


def save(finding_id: str) -> dict:
    """Write the change that was last shown for this finding, and nothing else."""
    p = _load()
    if p.get("finding") != finding_id or p.get("saved"):
        raise PatchError("There is no change waiting for this finding. Write one first.")
    result, _ = _find(finding_id)
    path, raw = _open(_root(result), p["file"])
    if str(path) != p["path"] or _sha(raw) != p["was"]:
        raise PatchError("The file changed since this was written. Write the change again.")
    text, eol = decode(raw)
    lines, at = text.split("\n"), p["line"] - 1
    new = "\n".join([*lines[:at], *p["after"], *lines[at + len(p["before"]):]]).replace("\n", eol).encode("utf-8")
    if _sha(new) != p["now"]:
        raise PatchError("The change no longer matches what was shown. Write it again.")
    _backup().write_bytes(raw)
    _store({**p, "saved": True})
    try:
        path.write_bytes(new)
    except OSError as exc:
        _store(p)
        raise PatchError(f"The file could not be written: {exc.strerror or exc}") from None
    return {k: p.get(k) for k in _SHOWN}


def undo() -> dict:
    """Put back the file as it was before the last save."""
    p = _load()
    if not p.get("saved"):
        raise PatchError("There is no saved change to undo.")
    path = Path(p["path"])
    try:
        now, original = path.read_bytes(), _backup().read_bytes()
    except OSError:
        raise PatchError("The file or its backup is gone, so there is nothing to put back.") from None
    if _sha(now) != p["now"] or _sha(original) != p["was"]:
        raise PatchError("The file changed after the save. Undo it in your editor or with git.")
    path.write_bytes(original)
    _store({**p, "saved": False})
    from argus.prooftest import take_back

    # A test for a hole that is open again would only fail.
    return {**{k: p.get(k) for k in _SHOWN}, "test_removed": take_back(p["finding"])}
