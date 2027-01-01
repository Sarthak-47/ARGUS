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
from collections import deque
from collections.abc import Callable

from argus.scanner.py_source import PyFile, PyProject, last, target
from argus.scanner.scope_match_py import class_route, function_route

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


def _text(node: ast.AST | None) -> str:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else ""


def _source(node: ast.AST) -> str:
    """A function's code without its decorators, signature and docstring."""
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return ast.unparse(node)
    return "\n".join(ast.unparse(n) for n in (node.body[1:] if ast.get_docstring(node) else node.body))


# --------------------------------------------------------------------------- #
# whose data a model holds
# --------------------------------------------------------------------------- #
def _owned_models(project: PyProject) -> tuple[set[str], set[str]]:
    """(every model, those that belong to a user: directly or through one other model)"""
    points: dict[str, set[str]] = {}
    bases: dict[str, list[str]] = {}
    users = {"User"}
    for f in project.files.values():
        for name, node in f.names.items():
            if not isinstance(node, ast.ClassDef):
                continue
            above = [last(b) for b in node.bases]
            if any(b in ("AbstractUser", "AbstractBaseUser") for b in above):
                users.add(name)
            links = set()
            for n in node.body:
                if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and last(n.value) in ("ForeignKey", "OneToOneField", "ManyToManyField"):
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
    def __init__(self, project: PyProject, route: Callable):
        self.project, self.route = project, route
        self.models, self.owned = _owned_models(project)
        self.default = ""   # what REST framework asks for when a view doesn't say
        self.whole = False
        self.opened: dict[ast.AST, dict[str, str]] = {}   # viewset -> the actions its addresses open, and where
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

    def asked(self, f: PyFile, node: ast.AST) -> str:
        """What a decorator, a mixin or a permission class checks, in the judge's words."""
        name = (_text(node) or last(node)).split(".")[-1]
        if name == "method_decorator" and isinstance(node, ast.Call) and node.args:
            inner = node.args[0]
            return "".join(self.asked(f, n) for n in (inner.elts if isinstance(inner, (ast.List, ast.Tuple)) else [inner]))
        if name in _KNOWN:
            return _KNOWN[name]
        found = self.project.find(f, name)
        if found or _SIGNS.search(name):
            return _ROLE if _SIGNS.search(name if not found else f"{name} {ast.unparse(found[1])}") else ""
        return ""

    def classes(self, f: PyFile, node: ast.AST | None) -> str:
        """The value of ``permission_classes``."""
        if isinstance(node, (ast.List, ast.Tuple)):
            # A permission class of the project's own decides something, whatever its name.
            return "".join(_KNOWN.get(last(e), _ROLE) for e in node.elts)
        return _ROLE  # put together somewhere else

    def before(self, f: PyFile, node: ast.AST) -> tuple[str, bool, list[str]]:
        """A function's or class's decorators: what they check, whether they set permissions, the verbs they allow."""
        said, sets, verbs = "", False, []
        for d in getattr(node, "decorator_list", []):
            name, args = last(d), d.args if isinstance(d, ast.Call) else []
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
    def add(self, verb: str, path: str, f: PyFile, line: int, guards: str, body: str, writes: bool, other: Callable | None = None) -> None:
        if "is_authenticated" in body:
            guards += _LOGIN
        body = re.sub(r"(?:self\.)?request\.user\.is_authenticated(?:\(\))?", " ", body).replace("self.request", "request")
        named = next((m for groups in _MODEL.findall(body) for m in groups if m in self.models), None)
        r = self.route(verb, path, f.rel, line, guards, body)
        r.writes, r.reads, r.by_id = writes, bool(_READS.search(body)), "<" in path
        r.shared = named not in self.owned
        r.other = other
        self.routes.append(r)

    def helpers(self, f: PyFile, body: str) -> str:
        """Code of the project's own functions that are handed the request, where a check often sits."""
        out = ""
        for m in re.finditer(r"(?<![\w.])(\w+)\((?=[^()]*\brequest\b)", body):
            if (found := self.project.find(f, m.group(1))) and isinstance(found[1], (ast.FunctionDef, ast.AsyncFunctionDef)):
                out += "\n" + _source(found[1])
        return out

    def function(self, f: PyFile, node: ast.FunctionDef, path: str, guards: str) -> None:
        said, sets, verbs = self.before(f, node)
        if " drf " in said:
            said = said.replace(" drf ", "") + ("" if sets else self.default)
        body = _source(node)
        body += self.helpers(f, body)
        writes = bool(_WRITES.search(body))
        verb = next((v for v in _VERBS if v in verbs), "GET") if verbs else "POST" if writes else "GET"
        self.add(verb, path, f, node.lineno, guards + said, body, writes,
                 lambda: function_route(self.project, f.rel, node, path, verb == "GET", "django"))

    def family(self, f: PyFile, node: ast.ClassDef, seen: tuple = ()) -> tuple[list[tuple[PyFile, ast.ClassDef]], set[str]] | None:
        """The class and the project classes it is built on, nearest first, and the library classes underneath."""
        chain, library = [(f, node)], set()
        for b in node.bases:
            name, found = last(b), self.project.view(f, b.value if isinstance(b, ast.Subscript) else b)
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

    def cls(self, f: PyFile, node: ast.ClassDef, path: str, guards: str, viewset: bool) -> None:
        family = self.family(f, node)
        if family is None:
            return
        chain, library = family
        methods: dict[str, tuple[PyFile, ast.FunctionDef]] = {}
        fields: dict[str, tuple[PyFile, ast.AST]] = {}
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

        def other(path: str, verb: str, names: tuple[str, ...], built_in: bool = False) -> Callable | None:
            if (opened := self.opened.get(node)) is not None:
                if names[0] not in opened:
                    return None
                path = opened[names[0]]
            does = ("read" if verb == "GET" else "change") if built_in else ""
            return lambda: class_route(self.project, f.rel, node, path, verb == "GET", names, does)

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
                         guards + (said if sets else asks + said), got, writes and (name in actions or bool(_WRITES.search(got))),
                         other(f"{path}<pk>/" if one else path, verb, (name, f"perform_{name}"), one and name not in methods))
            for name, (mf, m) in methods.items():
                call = next((d for d in m.decorator_list if isinstance(d, ast.Call) and last(d) in ("action", "detail_route", "list_route")), None)
                if call is None:
                    continue
                keys = {k.arg: k.value for k in call.keywords}
                verb = next((v for v in _VERBS if "methods" in keys and v in ast.unparse(keys["methods"]).upper()), "GET")
                one = last(call) == "detail_route" or ast.unparse(keys.get("detail", ast.Constant(False))) == "True"
                own = self.classes(mf, keys["permission_classes"]) if "permission_classes" in keys else asks
                got = body(*shared, name)
                self.add(verb, f"{path}<pk>/{name}/" if one else f"{path}{name}/", mf, m.lineno, guards + own, got, bool(_WRITES.search(got)),
                         other(f"{path}<pk>/" if one else path, verb, (name,)))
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
                     writes or bool(_WRITES.search(got)),
                     other(path, verb, (verb.lower(), *extra), verb.lower() not in methods and "<" in path and not library & {"CreateView", "CreateAPIView", "FormView"}))

    # ----------------------------------------------------------------------- #
    def included(self, f: PyFile, node: ast.AST) -> tuple[str, str] | None:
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
        pages: list[tuple[PyFile, str, str, ast.AST]] = []
        above: dict[tuple[str, str], tuple[tuple[str, str], str]] = {}  # block -> the block that includes it, and where
        routers: dict[tuple[str, str], tuple[tuple[str, str], str]] = {}
        sets: list[tuple[PyFile, str, str, ast.AST]] = []
        for f in self.project.files.values():
            todo = deque((node, target(node), "") for node in f.tree.body)
            while todo:
                node, block, front = todo.popleft()
                name = last(node.func) if isinstance(node, ast.Call) else ""
                if name in ("path", "re_path", "url") and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant):
                    at, view = front + _address(_text(node.args[0])), node.args[1]
                    if isinstance(view, ast.Call) and last(view.func) == "include" and view.args:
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

        for f, block, at, view in pages:   # InvoiceView.as_view({"get": "retrieve"})
            while isinstance(view, ast.Call) and last(view.func) != "as_view" and view.args:
                view = view.args[-1]
            if isinstance(view, ast.Call) and view.args and isinstance(view.args[0], ast.Dict) and isinstance(view.func, ast.Attribute) and (found := self.project.view(f, view.func.value)):
                self.opened.setdefault(found[1], {}).update({_text(v): _join(prefix((f.rel, block)) + at) for v in view.args[0].values})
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

    def page(self, f: PyFile, path: str, view: ast.AST, seen: set) -> None:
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


def django(project: PyProject, route: Callable) -> tuple[list, bool]:
    if not any(re.search(r"\b(?:from|import)\s+(?:django|rest_framework)\b", t) for t in project.files.texts.values()):
        return [], False
    reader = _Reader(project, route)
    return reader.read(), reader.whole
