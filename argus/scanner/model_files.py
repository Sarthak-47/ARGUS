"""Committed ML model files that would run code when loaded.

.pkl/.pt/.pth/.bin/.joblib/.ckpt files are usually Python pickles, and loading
a pickle can call any importable function. This scanner reads each file's
pickle opcodes with ``pickletools`` and lists the functions it would import.
It never unpickles anything.

A PyTorch checkpoint is a zip with the pickle inside (``*/data.pkl``); those
inner pickles are read the same way. A stream that won't parse is reported as
suspicious rather than skipped: deliberately broken pickles have been used to
slip past scanners that only accept well-formed ones.
"""

from __future__ import annotations

import io
import os
import pickletools
import zipfile
from pathlib import Path

from argus.config.defaults import IGNORE_DIRS
from argus.models import Finding, Severity

MODEL_SUFFIXES = {".pkl", ".pickle", ".pt", ".pth", ".bin", ".joblib", ".ckpt"}
MAX_MODEL_BYTES = 200_000_000
_MAX_OPS = 2_000_000

# module -> names that are dangerous in it ("*" = any name in the module).
_DANGEROUS: dict[str, set[str]] = {
    "os": {"*"}, "posix": {"*"}, "nt": {"*"}, "subprocess": {"*"}, "pty": {"*"},
    "socket": {"*"}, "shutil": {"*"}, "runpy": {"*"}, "webbrowser": {"*"},
    "importlib": {"*"}, "ctypes": {"*"}, "requests": {"*"}, "urllib.request": {"*"},
    "httpx": {"*"}, "pip": {"*"}, "sys": {"*"},
    "builtins": {"eval", "exec", "compile", "open", "__import__", "getattr", "setattr",
                 "globals", "breakpoint", "input"},
    "__builtin__": {"eval", "exec", "compile", "open", "__import__", "getattr"},
    "operator": {"attrgetter", "methodcaller"},
    "code": {"*"}, "pdb": {"*"}, "marshal": {"*"}, "types": {"CodeType", "FunctionType"},
}


def _is_dangerous(module: str, name: str) -> bool:
    for mod, names in _DANGEROUS.items():
        if module == mod or module.startswith(mod + "."):
            if "*" in names or name in names:
                return True
    return False


def pickle_imports(data: bytes) -> tuple[list[tuple[str, str]], str | None]:
    """The (module, name) pairs a pickle stream imports, and a parse error if any.

    GLOBAL carries both in its argument; STACK_GLOBAL takes them from the two
    most recent string pushes, which is how protocol 4+ pickles import.
    """
    imports: list[tuple[str, str]] = []
    strings: list[str] = []
    memo: dict[int, str] = {}
    memo_count = 0          # MEMOIZE numbers every memoised object, strings or not
    last_was_string = False
    try:
        for i, (op, arg, _pos) in enumerate(pickletools.genops(io.BytesIO(data))):
            if i > _MAX_OPS:
                break
            name = op.name
            pushed_string = False
            if name == "GLOBAL" and isinstance(arg, str):
                mod, _, attr = arg.partition(" ")
                imports.append((mod, attr))
            elif name in ("SHORT_BINUNICODE", "BINUNICODE", "UNICODE", "BINUNICODE8",
                          "SHORT_BINSTRING", "BINSTRING", "STRING"):
                strings.append(str(arg))
                pushed_string = True
            elif name == "MEMOIZE":
                if last_was_string:
                    memo[memo_count] = strings[-1]
                memo_count += 1
            elif name in ("PUT", "BINPUT", "LONG_BINPUT") and isinstance(arg, int):
                if last_was_string:
                    memo[arg] = strings[-1]
            elif name in ("GET", "BINGET", "LONG_BINGET") and isinstance(arg, int) and arg in memo:
                strings.append(memo[arg])
                pushed_string = True
            elif name == "STACK_GLOBAL" and len(strings) >= 2:
                imports.append((strings[-2], strings[-1]))
            elif name == "STOP":
                break
            # A memo store leaves the stack alone, so the string stays "last".
            if name not in ("MEMOIZE", "PUT", "BINPUT", "LONG_BINPUT"):
                last_was_string = pushed_string
    except Exception as exc:  # malformed / truncated stream
        return imports, f"{type(exc).__name__}: {exc}"
    return imports, None


def _streams(path: Path, data: bytes) -> list[tuple[str, bytes]]:
    """The pickle streams in a file: the file itself, or a torch zip's inner .pkl files."""
    if data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                return [(f"{path.name}:{n}", zf.read(n)) for n in zf.namelist()
                        if n.endswith(".pkl") and zf.getinfo(n).file_size <= MAX_MODEL_BYTES]
        except (zipfile.BadZipFile, OSError):
            return []
    # A pickle starts with PROTO (0x80) for protocol 2+, or an opcode for 0/1.
    if data[:1] == b"\x80" or path.suffix.lower() in (".pkl", ".pickle", ".joblib"):
        return [(path.name, data)]
    return []  # e.g. a .bin that's raw tensors / safetensors, not a pickle


def scan_model_files(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fn in filenames:
            full = Path(dirpath) / fn
            if full.suffix.lower() not in MODEL_SUFFIXES:
                continue
            try:
                if full.stat().st_size > MAX_MODEL_BYTES:
                    continue
                data = full.read_bytes()
            except OSError:
                continue
            rel = str(full.relative_to(root)).replace("\\", "/")
            for label, stream in _streams(full, data):
                imports, error = pickle_imports(stream)
                bad = sorted({f"{m}.{n}" for m, n in imports if _is_dangerous(m, n)})
                if bad:
                    findings.append(Finding(
                        title="Model file runs code when loaded",
                        severity=Severity.CRITICAL,
                        category="deserialization",
                        detector="model-files",
                        file=rel,
                        evidence=f"{label} imports {', '.join(bad[:8])}",
                        description=(
                            "This pickled model calls functions that can run commands, read files "
                            "or reach the network the moment anyone loads it (torch.load, "
                            "joblib.load, pickle.load). Model weights never need these."),
                        fix="Don't load this file. Get the model from a trusted source, and prefer "
                            "safetensors, which can't carry code.",
                        cwe="CWE-502",
                        confidence="high",
                    ))
                elif error and stream[:1] == b"\x80":
                    findings.append(Finding(
                        title="Malformed pickle in a model file",
                        severity=Severity.MEDIUM,
                        category="deserialization",
                        detector="model-files",
                        file=rel,
                        evidence=f"{label}: {error[:160]}",
                        description=(
                            "This pickle stream is broken partway through. Loaders still run "
                            "everything before the break, and broken streams have been used to "
                            "hide malicious models from scanners."),
                        fix="Re-export the model from its source, ideally as safetensors.",
                        cwe="CWE-502",
                        confidence="medium",
                    ))
    return findings
