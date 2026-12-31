"""Routes of Django and Django REST framework apps, for ``api_routes`` to judge.

Starts at the urls files and follows each address to its view: a function, a
class or a viewset. What runs before the view (decorators, mixins, permission
classes and the project's default) and what the view does are handed over in
words the judge knows. A view that can't be found, or that is built on a class
from a package Argus doesn't know, is left out rather than guessed at.
"""

from __future__ import annotations

import ast
import re
import warnings
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field

_LOGIN, _ROLE = " login_required ", " login_required permission "
# Turns away anyone who isn't signed in, or anyone without a right to be here.
_KNOWN = {"login_required": _LOGIN, "LoginRequiredMixin": _LOGIN, "AccessMixin": _LOGIN, "IsAuthenticated": _LOGIN,
          "IsAuthenticatedOrReadOnly": _LOGIN, "AllowAny": "", "permission_required": _ROLE, "user_passes_test": _ROLE,
          "staff_member_required": _ROLE, "PermissionRequiredMixin": _ROLE, "UserPassesTestMixin": _ROLE}
_SIGNS = re.compile(r"(?i)request\.user|is_authenticated|auth(?!or(?!iz))|log_?in|permission|token|api_?key|signature|superuser|"
                    r"is_staff|staff|admin|owner|member")

_GENERIC = {
    "CreateView": [("POST", True)], "UpdateView": [("POST", True)], "DeleteView": [("POST", True)], "FormView": [],
    "DetailView": [("GET", False)], "ListView": [], "TemplateView": [], "View": [], "RedirectView": [], "ArchiveIndexView": [],
    "APIView": [], "GenericAPIView": [], "CreateAPIView": [("POST", True)], "ListAPIView": [], "RetrieveAPIView": [("GET", False)],
    "UpdateAPIView": [("PUT", True)], "DestroyAPIView": [("DELETE", True)], "ListCreateAPIView": [("POST", True)],
    "RetrieveUpdateAPIView": [("GET", False), ("PUT", True)], "RetrieveDestroyAPIView": [("GET", False), ("DELETE", True)],
    "RetrieveUpdateDestroyAPIView": [("GET", False), ("PUT", True), ("DELETE", True)]}
# action -> verb, on one record, writes
_ACTIONS = {"create": ("POST", False, True), "update": ("PUT", True, True), "partial_update": ("PATCH", True, True),
            "destroy": ("DELETE", True, True), "retrieve": ("GET", True, False)}
_VIEWSETS = {"ViewSet": (), "GenericViewSet": (), "ViewSetMixin": (), "ReadOnlyModelViewSet": ("retrieve",),
             "ModelViewSet": ("create", "update", "destroy", "retrieve")}
_MIXINS = {"CreateModelMixin": ("create",), "UpdateModelMixin": ("update",), "DestroyModelMixin": ("destroy",),
           "RetrieveModelMixin": ("retrieve",), "ListModelMixin": ()}
_HARMLESS = {"object", "ABC", "Generic", "ContextMixin", "TemplateResponseMixin", "SuccessMessageMixin", "FormMixin", "ModelFormMixin",
             "SingleObjectMixin", "MultipleObjectMixin"}

_WRITES = re.compile(
    r"objects\.(?:create|update|bulk_\w+|get_or_create|update_or_create)\(|\)\.(?:update|delete)\(|"
    r"(?<![\w.])(?!cache|session|storage|default_storage|messages|response)\w[\w.]*(?<!session)(?<!cache)\.(?:save|delete)\(|"
    r"(?i:['\"]\s*(?:insert\s+into|update\s+\w+\s+set|delete\s+from)\b)")
_READS = re.compile(r"objects\.|get_object_or_404|queryset|\bmodel\s*=")
_MODEL = re.compile(r"\b([A-Z]\w+)\.(?:objects|\w*manager)\b|get_(?:object|list)_or_404\(\s*([A-Z]\w+)|\bmodel\s*=\s*(?:\w+\.)*([A-Z]\w+)")
_VERBS = ("DELETE", "PUT", "PATCH", "POST")


@dataclass
class _File:
    rel: str
    tree: ast.Module
    names: dict[str, ast.AST] = field(default_factory=dict)            # classes and functions
    imports: dict[str, tuple[str, str]] = field(default_factory=dict)  # local name -> module, name in it
    stars: list[str] = field(default_factory=list)
    lists: set[str] = field(default_factory=set)                       # lists written out in the file


def _last(node: ast.AST) -> str:
    """The last word of a name: ``views.edit`` -> edit, ``login_required(x)`` -> login_required."""
    while isinstance(node, (ast.Call, ast.Subscript)):
        node = node.func if isinstance(node, ast.Call) else node.value
    return node.attr if isinstance(node, ast.Attribute) else node.id if isinstance(node, ast.Name) else ""


def _target(node: ast.AST) -> str:
    """The name a statement gives a value to: ``api = [...]``, ``api += [...]``."""
    to = node.targets[0] if isinstance(node, ast.Assign) else getattr(node, "target", None) if isinstance(node, (ast.AugAssign, ast.AnnAssign)) else None
    return to.id if isinstance(to, ast.Name) else ""


def _text(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _source(node: ast.AST) -> str:
    """A function's code without its decorators, signature and docstring."""
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return ast.unparse(node)
    return "\n".join(ast.unparse(n) for n in (node.body[1:] if ast.get_docstring(node) else node.body))


class _Project:
    def __init__(self, files: dict[str, str]):
        self.files: dict[str, _File] = {}
        self.named: dict[str, list[_File]] = {}  # by the last part of their path
        for rel, text in files.items():
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = ast.parse(text)
            except (SyntaxError, ValueError, RecursionError):
                continue
            f = _File(rel, tree)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    module = self._module(rel, node.level, node.module or "")
                    for a in node.names:
                        if a.name == "*":
                            f.stars.append(module)
                        else:
                            f.imports[a.asname or a.name] = (module, a.name)
                elif isinstance(node, ast.Import):
                    for a in node.names:
                        f.imports[a.asname or a.name.split(".")[0]] = (a.name, "")
            for node in tree.body:
                if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                    f.names[node.name] = node
                elif isinstance(node, ast.Assign) and isinstance(node.value, (ast.List, ast.BinOp, ast.Call)) and _target(node):
                    f.lists.add(_target(node))
            self.files[rel] = f

    @staticmethod
    def _module(rel: str, level: int, module: str) -> str:
        if not level:
            return module
        parts = rel.split("/")[:-1]
        parts = parts[:len(parts) - level + 1] if level > 1 else parts
        return ".".join([*parts, *([module] if module else [])])

    def file(self, module: str, near: str = "") -> _File | None:
        """The project file of a module; its folder may sit anywhere under the scanned one."""
        path = module.replace(".", "/")
        if not self.named:
            for f in self.files.values():
                self.named.setdefault(f.rel.rsplit("/", 1)[-1], []).append(f)
        hits = [f for end in (f"{path}.py", f"{path}/__init__.py") for f in self.named.get(end.rsplit("/", 1)[-1], [])
                if f.rel == end or f.rel.endswith("/" + end)]
        return max(hits, key=lambda f: len(_shared(f.rel, near)), default=None)

    def find(self, f: _File, name: str, depth: int = 0) -> tuple[_File, ast.AST] | None:
        """A class or function by the name ``f`` knows it by."""
        if name in f.names:
            return f, f.names[name]
        if depth > 4:
            return None
        if name in f.imports:
            module, real = f.imports[name]
            there = self.file(module, f.rel)
            return self.find(there, real, depth + 1) if there and there is not f else None
        for module in f.stars:
            there = self.file(module, f.rel)
            if there and there is not f and (got := self.find(there, name, depth + 1)):
                return got
        return None

    def view(self, f: _File, node: ast.AST) -> tuple[_File, ast.AST] | None:
        if isinstance(node, ast.Name):
            return self.find(f, node.id)
        if isinstance(node, ast.Attribute):  # views.edit, app.views.edit
            owner = ast.unparse(node.value)
            module, real = f.imports.get(owner.split(".")[0], ("", ""))
            full = ".".join(p for p in ([module, real] if real else []) if p) or owner
            there = self.file(full, f.rel) or (self.file(module, f.rel) if module else None)
            return self.find(there, node.attr) if there else None
        return None


def _shared(a: str, b: str) -> str:
    n = 0
    while n < min(len(a), len(b)) and a[n] == b[n]:
        n += 1
    return a[:n]


# --------------------------------------------------------------------------- #
# whose data a model holds
# --------------------------------------------------------------------------- #
def _owned_models(project: _Project) -> tuple[set[str], set[str]]:
    """(every model, those that belong to a user: directly or through one other model)"""
    points: dict[str, set[str]] = {}
    bases: dict[str, list[str]] = {}
    users = {"User"}
    for f in project.files.values():
        for name, node in f.names.items():
            if not isinstance(node, ast.ClassDef):
                continue
            above = [_last(b) for b in node.bases]
            if any(b in ("AbstractUser", "AbstractBaseUser") for b in above):
                users.add(name)
            links = set()
            for n in node.body:
                if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and _last(n.value) in ("ForeignKey", "OneToOneField", "ManyToManyField"):
                    to = n.value.args[0] if n.value.args else next((k.value for k in n.value.keywords if k.arg == "to"), None)
                    word = (_text(to) or ast.unparse(to)).split(".")[-1] if to is not None else ""
                    links.add("User" if re.search(r"AUTH_USER_MODEL|get_user_model", word) else name if word == "self" else word)
            if links or any(b == "Model" or b.endswith("Model") for b in above) or name in users:
                points.setdefault(name, set()).update(links)
                bases[name] = above
    owned = {n for n in points if n in users or points[n] & users}
    for _ in range(2):
        owned |= {n for n in points if points[n] & owned or set(bases.get(n, [])) & owned}
    return set(points), owned | users


# --------------------------------------------------------------------------- #
# what runs before a view
# --------------------------------------------------------------------------- #
class _Reader:
    def __init__(self, project: _Project, route: Callable):
        self.project, self.route = project, route
        self.models, self.owned = _owned_models(project)
        self.default = ""   # what REST framework asks for when a view doesn't say
        self.whole = False
        for f in project.files.values():
            for node in ast.walk(f.tree):
                if isinstance(node, ast.Dict):
                    for k, v in zip(node.keys, node.values):
                        if _text(k) == "DEFAULT_PERMISSION_CLASSES" and isinstance(v, (ast.Tuple, ast.List)):
                            self.default = self.default or "".join(self.asked(f, e) for e in v.elts)
                elif _text(node).endswith(".LoginRequiredMiddleware"):
                    self.whole = True
            if "middleware" in f.rel.lower():
                text = ast.unparse(f.tree)
                self.whole |= bool(re.search(r"request\.user|is_authenticated", text)
                                   and re.search(r"redirect|\b40[13]\b|PermissionDenied|Forbidden|Unauthorized", text))

    def asked(self, f: _File, node: ast.AST) -> str:
        """What a decorator, a mixin or a permission class checks, in the judge's words."""
        name = (_text(node) or _last(node)).split(".")[-1]
        if name == "method_decorator" and isinstance(node, ast.Call) and node.args:
            inner = node.args[0]
            return "".join(self.asked(f, n) for n in (inner.elts if isinstance(inner, (ast.List, ast.Tuple)) else [inner]))
        if name in _KNOWN:
            return _KNOWN[name]
        found = self.project.find(f, name)
        if found or _SIGNS.search(name):
            return _ROLE if _SIGNS.search(name if not found else f"{name} {ast.unparse(found[1])}") else ""
        return ""

    def classes(self, f: _File, node: ast.AST | None) -> str:
        """The value of ``permission_classes``."""
        if isinstance(node, (ast.List, ast.Tuple)):
            # A permission class of the project's own decides something, whatever its name.
            return "".join(_KNOWN.get(_last(e), _ROLE) for e in node.elts)
        return _ROLE  # put together somewhere else

    def before(self, f: _File, node: ast.AST) -> tuple[str, bool, list[str]]:
        """A function's or class's decorators: what they check, whether they set permissions, the verbs they allow."""
        said, sets, verbs = "", False, []
        for d in getattr(node, "decorator_list", []):
            name, args = _last(d), d.args if isinstance(d, ast.Call) else []
            if name == "permission_classes" and args:
                said, sets = said + self.classes(f, args[0]), True
            elif name in ("api_view", "require_http_methods"):
                verbs = re.findall(r"[A-Z]+", ast.unparse(args[0]).upper()) if args else ["GET"]
                said += "" if name != "api_view" else " drf "
            elif name.startswith("require_"):
                verbs = ["POST"] if name == "require_POST" else ["GET"] if name in ("require_GET", "require_safe") else verbs
            else:
                said += self.asked(f, d)
        return said, sets, verbs

    # ----------------------------------------------------------------------- #
    def add(self, verb: str, path: str, f: _File, line: int, guards: str, body: str, writes: bool) -> None:
        if "is_authenticated" in body:
            guards += _LOGIN
        body = re.sub(r"(?:self\.)?request\.user\.is_authenticated(?:\(\))?", " ", body).replace("self.request", "request")
        named = next((m for groups in _MODEL.findall(body) for m in groups if m in self.models), None)
        r = self.route(verb, path, f.rel, line, guards, body)
        r.writes, r.reads, r.by_id = writes, bool(_READS.search(body)), "<" in path
        r.shared = named not in self.owned
        self.routes.append(r)

    def helpers(self, f: _File, body: str) -> str:
        """Code of the project's own functions that are handed the request, where a check often sits."""
        out = ""
        for m in re.finditer(r"(?<![\w.])(\w+)\((?=[^()]*\brequest\b)", body):
            if (found := self.project.find(f, m.group(1))) and isinstance(found[1], (ast.FunctionDef, ast.AsyncFunctionDef)):
                out += "\n" + _source(found[1])
        return out

    def function(self, f: _File, node: ast.FunctionDef, path: str, guards: str) -> None:
        said, sets, verbs = self.before(f, node)
        if " drf " in said:
            said = said.replace(" drf ", "") + ("" if sets else self.default)
        body = _source(node)
        body += self.helpers(f, body)
        writes = bool(_WRITES.search(body))
        verb = next((v for v in _VERBS if v in verbs), "GET") if verbs else "POST" if writes else "GET"
        self.add(verb, path, f, node.lineno, guards + said, body, writes)

    def family(self, f: _File, node: ast.ClassDef, seen: tuple = ()) -> tuple[list[tuple[_File, ast.ClassDef]], set[str]] | None:
        """The class and the project classes it is built on, nearest first, and the library classes underneath."""
        chain, library = [(f, node)], set()
        for b in node.bases:
            name, found = _last(b), self.project.view(f, b.value if isinstance(b, ast.Subscript) else b)
            if found and isinstance(found[1], ast.ClassDef) and found[1] not in seen:
                rest = self.family(*found, (*seen, node))
                if rest is None:
                    return None
                chain += rest[0]
                library |= rest[1]
            elif name in _GENERIC or name in _VIEWSETS or name in _MIXINS or name in _KNOWN or name in _HARMLESS or _SIGNS.search(name):
                library.add(name)
            else:
                return None
        return chain, library

    def cls(self, f: _File, node: ast.ClassDef, path: str, guards: str, viewset: bool) -> None:
        family = self.family(f, node)
        if family is None:
            return
        chain, library = family
        methods: dict[str, tuple[_File, ast.FunctionDef]] = {}
        fields: dict[str, tuple[_File, ast.AST]] = {}
        for cf, c in reversed(chain):
            for n in c.body:
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods[n.name] = (cf, n)
                elif isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                    fields[ast.unparse(n.targets[0] if isinstance(n, ast.Assign) else n.target)] = (cf, n.value)
            guards += self.before(cf, c)[0]
        guards += "".join(_KNOWN.get(b, _ROLE if _SIGNS.search(b) else "") for b in library)
        rest = viewset or any("API" in b or b in _MIXINS for b in library)
        asks = ""
        if rest:
            asks = self.classes(*fields["permission_classes"]) if "permission_classes" in fields else self.default
            if {"get_permissions", "check_permissions", "initial"} & methods.keys():
                asks = _ROLE
        data = "\n".join(f"{k} = {ast.unparse(v[1])}" for k, v in fields.items() if k in ("model", "queryset", "filter_backends", "slug_field"))

        def body(*names: str) -> str:
            """The named methods, and those of the class they call."""
            todo, done, out = list(names), set(), [data]
            while todo:
                name = todo.pop(0)
                if name in done or name not in methods:
                    continue
                done.add(name)
                code = _source(methods[name][1])
                out += [code, self.helpers(methods[name][0], code)]
                todo += re.findall(r"self\.(\w+)\(", code)
            return "\n".join(out)

        shared = ("get_queryset", "get_object", "dispatch", "setup", "test_func", "filter_queryset")
        line = node.lineno
        if viewset:
            actions = {a for b in library for a in (*_VIEWSETS.get(b, ()), *_MIXINS.get(b, ()))}
            for name in [a for a in _ACTIONS if a in actions or a in methods]:
                verb, one, writes = _ACTIONS[name]
                if name == "partial_update" and "update" in actions:
                    continue
                got = body(*shared, name, f"perform_{name}")
                said, sets, _ = self.before(*methods[name]) if name in methods else ("", False, [])
                self.add(verb, f"{path}<pk>/" if one else path, f, methods[name][1].lineno if name in methods and methods[name][0] is f else line,
                         guards + (said if sets else asks + said), got, writes and (name in actions or bool(_WRITES.search(got))))
            for name, (mf, m) in methods.items():
                call = next((d for d in m.decorator_list if isinstance(d, ast.Call) and _last(d) in ("action", "detail_route", "list_route")), None)
                if call is None:
                    continue
                keys = {k.arg: k.value for k in call.keywords}
                verb = next((v for v in _VERBS if "methods" in keys and v in ast.unparse(keys["methods"]).upper()), "GET")
                one = _last(call) == "detail_route" or ast.unparse(keys.get("detail", ast.Constant(False))) == "True"
                own = self.classes(mf, keys["permission_classes"]) if "permission_classes" in keys else asks
                got = body(*shared, name)
                self.add(verb, f"{path}<pk>/{name}/" if one else f"{path}{name}/", mf, m.lineno, guards + own, got, bool(_WRITES.search(got)))
            return
        verbs = {v: w for b in library for v, w in _GENERIC.get(b, [])}
        for name in ("get", "post", "put", "patch", "delete"):
            if name in methods:
                verbs.setdefault(name.upper(), False)
        if "form_valid" in methods:
            verbs.setdefault("POST", False)
        for verb, writes in verbs.items():
            extra = {"POST": ("form_valid", "perform_create"), "PUT": ("perform_update",), "DELETE": ("perform_destroy",)}.get(verb, ())
            got = body(*shared, verb.lower(), *extra)
            own = methods.get(verb.lower())
            said, sets, _ = self.before(*own) if own else ("", False, [])
            self.add(verb, path, own[0] if own else f, own[1].lineno if own else line, guards + (said if sets else asks + said), got,
                     writes or bool(_WRITES.search(got)))

    # ----------------------------------------------------------------------- #
    def included(self, f: _File, node: ast.AST) -> tuple[str, str] | None:
        """What ``include(…)`` brings in: a urls file, or one list of addresses in it."""
        if there := self.project.file(_text(node), f.rel) if _text(node) else None:
            return there.rel, ""
        first, _, rest = ast.unparse(node).partition(".")
        if not rest and first in f.lists:
            return f.rel, first
        if first not in f.imports:
            return None
        module, real = f.imports[first]
        # from app import blog; from blog import urls as blog_urls; import blog.urls
        for path in (".".join(filter(None, (module, real, rest))), f"{first}.{rest}" if rest else ""):
            if path and (there := self.project.file(path, f.rel)):
                return there.rel, ""
        there = self.project.file(module, f.rel) if real and not rest else None
        return (there.rel, real if real in there.lists else "") if there else None

    def read(self) -> list:
        self.routes: list = []
        # A block is a urls file, or one list of addresses in it: (file, name), "" for all of it.
        pages: list[tuple[_File, str, str, ast.AST]] = []
        above: dict[tuple[str, str], tuple[tuple[str, str], str]] = {}  # block -> the block that includes it, and where
        routers: dict[tuple[str, str], tuple[tuple[str, str], str]] = {}
        sets: list[tuple[_File, str, str, ast.AST]] = []
        for f in self.project.files.values():
            todo = deque((node, _target(node), "") for node in f.tree.body)
            while todo:
                node, block, front = todo.popleft()
                name = _last(node.func) if isinstance(node, ast.Call) else ""
                if name in ("path", "re_path", "url") and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant):
                    at, view = front + _address(_text(node.args[0])), node.args[1]
                    if isinstance(view, ast.Call) and _last(view.func) == "include" and view.args:
                        inner = view.args[0].elts[0] if isinstance(view.args[0], ast.Tuple) and view.args[0].elts else view.args[0]
                        if isinstance(inner, (ast.List, ast.Tuple)):  # written out right there
                            todo.extend((n, block, at) for n in inner.elts)
                        elif there := self.included(f, inner):
                            if there != (f.rel, block):
                                above.setdefault(there, ((f.rel, block), at))
                        elif isinstance(inner, ast.Attribute) and inner.attr == "urls":
                            routers[f.rel, ast.unparse(inner.value).split(".")[-1]] = (f.rel, block), at
                    else:
                        pages.append((f, block, at, view))
                    continue
                if name == "register" and isinstance(node.func, ast.Attribute) and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant):
                    sets.append((f, ast.unparse(node.func.value).split(".")[-1], _address(_text(node.args[0])), node.args[1]))
                todo.extend((n, block, front) for n in ast.iter_child_nodes(node))

        def prefix(block: tuple[str, str], depth: int = 0) -> str:
            if depth > 8:
                return ""
            if block in above:
                outer, at = above[block]
                return prefix(outer, depth + 1) + at
            return prefix((block[0], ""), depth + 1) if block[1] else ""

        seen = set()
        for f, block, at, view in pages:
            self.page(f, _join(prefix((f.rel, block)) + at), view, seen)
        for f, router, at, view in sets:
            found = self.project.view(f, view)
            if found and isinstance(found[1], ast.ClassDef) and (found[1], "set") not in seen:
                seen.add((found[1], "set"))
                block, front = routers.get((f.rel, router)) or next((r for (_, name), r in routers.items() if name == router), ((f.rel, ""), ""))
                self.cls(*found, _join(f"{prefix(block)}{front}{at}/"), "", True)
        return self.routes

    def page(self, f: _File, path: str, view: ast.AST, seen: set) -> None:
        guards = ""
        while isinstance(view, ast.Call) and not (isinstance(view.func, ast.Attribute) and view.func.attr == "as_view"):
            if not view.args:
                return
            guards += self.asked(f, view.func)
            view = view.args[-1]
        viewset = False
        if isinstance(view, ast.Call):
            viewset = bool(view.args)  # as_view({"get": "list"})
            view = view.func.value
        found = self.project.view(f, view)
        if not found or found[1] in seen:
            return
        seen.add(found[1])
        if isinstance(found[1], ast.ClassDef):
            self.cls(*found, path, guards, viewset)
        else:
            self.function(*found, path, guards)


def _address(said: str) -> str:
    """``^notes/(?P<pk>\\d+)/$`` as ``notes/<pk>/``."""
    said = re.sub(r"\(\?P<(\w+)>(?:[^()]|\((?:[^()]|\([^()]*\))*\))*\)", r"<\1>", said)
    said = re.sub(r"\((?!\?)(?:[^()]|\([^()]*\))*\)", "<id>", said)
    return re.sub(r"/\?(?=\$|$)", "/", said).replace("^", "").replace("$", "").replace("\\", "")


def _join(path: str) -> str:
    return re.sub(r"/{2,}", "/", "/" + path)


def django(files: dict[str, str], route: Callable) -> tuple[list, bool]:
    if not any(re.search(r"\b(?:from|import)\s+(?:django|rest_framework)\b", t) for t in files.values()):
        return [], False
    reader = _Reader(_Project({r: t for r, t in files.items() if "/migrations/" not in r}), route)
    return reader.read(), reader.whole
