"""Finds functions and classes across the files of a Python project, without running it."""

from __future__ import annotations

import ast
import warnings
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field

FUNCTION = (ast.FunctionDef, ast.AsyncFunctionDef)


@dataclass
class PyFile:
    rel: str
    tree: ast.Module
    names: dict[str, ast.AST] = field(default_factory=dict)            # classes and functions
    values: dict[str, ast.AST] = field(default_factory=dict)           # what else the file gives a name to
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)  # local name -> module, name in it
    stars: list[str] = field(default_factory=list)
    lists: set[str] = field(default_factory=set)                       # lists written out in the file


def last(node: ast.AST | None) -> str:
    """The last word of a name: ``views.edit`` -> edit, ``login_required(x)`` -> login_required."""
    while isinstance(node, (ast.Call, ast.Subscript)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def target(node: ast.AST) -> str:
    """The name a statement gives a value to: ``api = [...]``, ``api += [...]``."""
    to = node.targets[0] if isinstance(node, ast.Assign) else getattr(node, "target", None) if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else None
    return to.id if isinstance(to, ast.Name) else ""


def parse(text: str) -> ast.Module | None:
    try:
        with warnings.catch_warnings():  # their stray backslashes are not our news
            warnings.simplefilter("ignore")
            return ast.parse(text)
    except (SyntaxError, ValueError, RecursionError):
        return None


class _Files(Mapping):
    """The files that are valid Python, each parsed when it's first asked for."""

    def __init__(self, texts: dict[str, str]):
        self.texts, self.done = texts, {}

    def __getitem__(self, rel: str) -> PyFile:
        if rel not in self.done:
            tree = parse(self.texts[rel])
            self.done[rel] = _read(rel, tree) if tree else None
        if self.done[rel] is None:
            raise KeyError(rel)
        return self.done[rel]

    def __iter__(self) -> Iterator[str]:
        return (rel for rel in self.texts if self.get(rel))

    def __len__(self) -> int:
        return sum(1 for _ in self)


def _read(rel: str, tree: ast.Module) -> PyFile:
    f = PyFile(rel, tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            module = _module(rel, node.level, node.module or "")
            for a in node.names:
                if a.name == "*":
                    f.stars.append(module)
                else:
                    f.imports[a.asname or a.name] = (module, a.name)
        elif isinstance(node, ast.Import):
            for a in node.names:
                f.imports[a.asname or a.name.split(".")[0]] = (a.name, "")
    for node in tree.body:
        if isinstance(node, (ast.ClassDef, *FUNCTION)):
            f.names[node.name] = node
        elif isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None and target(node):
            f.values[target(node)] = node.value
            if isinstance(node, ast.Assign) and isinstance(node.value, (ast.List, ast.BinOp, ast.Call)):
                f.lists.add(target(node))
    return f


def _module(rel: str, level: int, module: str) -> str:
    if not level:
        return module
    parts = rel.split("/")[:-1]
    parts = parts[:len(parts) - level + 1] if level > 1 else parts
    return ".".join([*parts, *([module] if module else [])])


class PyProject:
    def __init__(self, texts: dict[str, str]):
        self.files = _Files(texts)
        self._named: dict[str, list[str]] = {}  # by the last part of their path
        for rel in texts:
            self._named.setdefault(rel.rsplit("/", 1)[-1], []).append(rel)

    def file(self, module: str, near: str = "") -> PyFile | None:
        """The project file of a module; its folder may sit anywhere under the scanned one."""
        path = module.replace(".", "/")
        hits = [f for end in (f"{path}.py", f"{path}/__init__.py") for rel in self._named.get(end.rsplit("/", 1)[-1], [])
                if (rel == end or rel.endswith("/" + end)) and (f := self.files.get(rel))]
        return max(hits, key=lambda f: _shared(f.rel, near), default=None)

    def find(self, f: PyFile, name: str, depth: int = 0) -> tuple[PyFile, ast.AST] | None:
        """A class or function by the name ``f`` knows it by."""
        return self._look(f, name, "names", depth)

    def value(self, f: PyFile, name: str) -> tuple[PyFile, ast.AST] | None:
        """What a name that isn't a class or function was given: ``crud = Crud(Item)``."""
        return self._look(f, name, "values")

    def _look(self, f: PyFile, name: str, where: str, depth: int = 0) -> tuple[PyFile, ast.AST] | None:
        if name in (known := getattr(f, where)):
            return f, known[name]
        if depth > 4:
            return None
        if name in f.imports:
            module, real = f.imports[name]
            there = self.file(module, f.rel)
            return self._look(there, real, where, depth + 1) if there and there is not f else None
        for module in f.stars:
            there = self.file(module, f.rel)
            if there and there is not f and (got := self._look(there, name, where, depth + 1)):
                return got
        return None

    def module(self, f: PyFile, owner: str) -> PyFile | None:
        """The file behind ``views`` or ``app.views`` in this file."""
        module, real = f.imports.get(owner.split(".")[0], ("", ""))
        full = ".".join(p for p in ([module, real] if real else []) if p) or owner
        return self.file(full, f.rel) or (self.file(module, f.rel) if module else None)

    def view(self, f: PyFile, node: ast.AST) -> tuple[PyFile, ast.AST] | None:
        if isinstance(node, ast.Name):
            return self.find(f, node.id)
        if isinstance(node, ast.Attribute):  # views.edit, app.views.edit
            there = self.module(f, ast.unparse(node.value))
            return self.find(there, node.attr) if there else None
        return None


def _shared(a: str, b: str) -> int:
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return n
