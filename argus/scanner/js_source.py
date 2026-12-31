"""Reading JavaScript and TypeScript without a parser: comments, brackets, functions and imports."""

from __future__ import annotations

import os
import re
from pathlib import Path

JS_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")

JS_TOKEN = re.compile(
    r"//[^\n]*|/\*.*?\*/|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"|`(?:\\.|[^`\\])*`", re.S)


def strip_comments(text: str) -> str:
    return JS_TOKEN.sub(
        lambda m: re.sub(r"[^\n]", " ", m.group()) if m.group().startswith(("//", "/*")) else m.group(), text)


def balanced(text: str, start: int) -> int:
    """Index just past the bracket that closes the one at ``start``."""
    depth, i = 0, start
    while i < len(text):
        c = text[i]
        if c in "'\"`/":
            m = JS_TOKEN.match(text, i)
            if m:
                i = m.end()
                continue
        elif c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
            if depth <= 0:
                return i + 1
        i += 1
    return len(text)


def arguments(text: str, start: int) -> list[str]:
    """The arguments of the call whose bracket opens at ``start``."""
    end, i, last, args = balanced(text, start) - 1, start + 1, start + 1, []
    while i < end:
        c = text[i]
        if c in "'\"`/" and (m := JS_TOKEN.match(text, i)):
            i = m.end()
        elif c in "([{":
            i = balanced(text, i)
        else:
            if c == ",":
                args.append(text[last:i].strip())
                last = i + 1
            i += 1
    return [a for a in [*args, text[last:end].strip()] if a]


def function(text: str, name: str) -> str | None:
    """Source of a function called ``name`` in this file: declaration, arrow, export or method."""
    n = re.escape(name)
    for pattern in (rf"\bfunction\s*\*?\s*{n}\s*(?:<[^>(]*>)?\s*(\()",
                    rf"\b(?:const|let|var)\s+{n}\s*(?::[^=\n]+)?=\s*()",
                    rf"\b(?:exports|this|\w+\.prototype)\.{n}\s*=\s*()",
                    rf"(?m)^\s*(?:static\s+|public\s+|async\s+)*{n}\s*(?:=\s*(?:async\s*)?)?(\()[^\n]*(?:\{{|=>)"):
        if m := re.search(pattern, text):
            if m.group(1):  # parameters, then the body
                after = balanced(text, m.start(1))
                brace = text.find("{", after)
                return text[m.start():balanced(text, brace)] if brace >= 0 else None
            end = m.end()
            while end < len(text) and text[end] not in ";":
                if text[end] in "([{":
                    end = balanced(text, end)
                    # A statement without a semicolon ends where its last bracket does.
                    if re.match(r"\s*\n\s*(?:\n|const|let|var|export|module|function|exports|router|app|//|$)", text[end:]):
                        break
                else:
                    end += 1
            return text[m.start():end]
    return None


class Project:
    """The JS files of one scan, and how they import each other."""

    def __init__(self, root: Path, files: dict[str, str]):
        self.root, self.files = root, files
        self._imports: dict[str, dict[str, str]] = {}

    def imports(self, rel: str) -> dict[str, str]:
        """Local name -> project file, for relative and @/ or ~/ imports."""
        if rel in self._imports:
            return self._imports[rel]
        out = self._imports[rel] = {}
        for m in re.finditer(
                r"(?:import\s+([^'\";]+?)\s+from\s+|(?:const|let|var)\s+([^=;]+?)\s*=\s*(?:await\s+import|require)\(\s*)"
                r"['\"]((?:\.{1,2}|@|~)/[^'\"]*|\.{1,2})['\"]", self.files[rel]):
            if target := self.resolve(rel, m.group(3)):
                for name in re.findall(r"[A-Za-z_$][\w$]*", re.sub(r"\b\w+\s+as\s+|\b\w+\s*:\s*|\*", " ",
                                                                  m.group(1) or m.group(2))):
                    out[name] = target
        return out

    def resolve(self, rel: str, spec: str) -> str | None:
        if spec.startswith(("@/", "~/")):
            # The usual aliases: the nearest folder that has this path, or its src/.
            parents = [str(p).replace("\\", "/") for p in Path(rel).parents]
            bases = [f"{'' if p == '.' else p + '/'}{sub}{spec[2:]}" for p in parents for sub in ("", "src/")]
        else:
            bases = [os.path.normpath(os.path.join(os.path.dirname(rel), spec)).replace("\\", "/")]
        for base in bases:
            stem = re.sub(r"\.(?:js|mjs|cjs|jsx)$", "", base)
            for candidate in (base, *(stem + e for e in JS_EXT), *(f"{base}/index{e}" for e in JS_EXT)):
                if candidate in self.files:
                    return candidate
        return None

    def handler(self, rel: str, expr: str, imports: dict[str, str]) -> str | None:
        """The code an Express handler argument runs, or None when it can't be found."""
        if re.search(r"=>|\bfunction\b", expr):
            return expr
        # asyncHandler(controller.remove), controller.remove.bind(controller)
        expr = re.sub(r"\.bind\([^)]*\)$", "", expr)
        while m := re.fullmatch(r"[\w$.]+\(\s*([\w$.]+(?:\([^()]*\))?)\s*\)", expr):
            expr = m.group(1)
        expr = re.sub(r"^([\w$.]+)\([^()]*\)$", r"\1", expr)  # a function that returns the handler
        parts = expr.split(".")
        if not all(re.fullmatch(r"[\w$]+", p) for p in parts) or len(parts) > 2:
            return None
        where = imports.get(parts[0])
        # const orders = new OrderHandler(db)
        if not where and len(parts) == 2 and (m := re.search(
                rf"\b{re.escape(parts[0])}\s*=\s*new\s+(\w+)", self.files[rel])):
            where = imports.get(m.group(1))
        return function(self.files[where or rel], parts[-1])
