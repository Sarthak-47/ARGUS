"""The Python side of ``scope_match``: one organisation is checked, another one's record is opened.

    require_member(db, user, org_id)                          # yours, so this passes
    db.query(Invoice).filter(Invoice.id == invoice_id).delete()   # but whose is this one?

Follows what the caller sends through a FastAPI, Flask or Django route: into the
dependencies, decorators, permission classes, services and helpers of the same
project. Ids that meet in one query, one comparison or one check belong together;
a record is reported when nothing leads from its id to an organisation or to who
is asking. Code that can't be followed counts as such a link.
"""

from __future__ import annotations

import ast
import re
from collections.abc import Iterable
from dataclasses import dataclass, field

from argus.scanner.py_source import FUNCTION, PyFile, PyProject, last
from argus.scanner.scope_match import NARROW, PERSON, SCOPE, WIDE

_RECORD = re.compile(r"^(?:id|pk|uuid|\w+_(?:id|pk|uuid)|\w+Id)$")
_WORD = re.compile(rf"(?i)^(?:\w*_)?(?:{WIDE}|{NARROW})(?:s|_?(?:id|pk|slug|uuid|key|members?|memberships?))?(?:__\w+)?$")
_WIDE_WORD = re.compile(rf"(?i)^(?:\w*_)?{WIDE}(?:s|_?(?:id|pk|slug|uuid|key|members?|memberships?))?(?:__\w+)?$")
_WHO = re.compile(r"(?i)^(?:_?(?:current|request|auth\w*|logged_?in|acting|session|db)_?(?:user|member|account)\w*|user|me|principal|actor|viewer|caller|requester|identity|claims|"
                  r"auth(?:_?\w+)?|token_?(?:data|payload|user)|member(?:ship)?|(?:current|active|my)_\w+|jwt_\w+|api_key)$")
_SCOPED_THING = re.compile(rf"(?i)^(?:{WIDE})(?:_ctx|_context)?$")
_CHECK = re.compile(r"(?i)^_*(?:require|assert|ensure|verify|validate|check|enforce|authori[sz]e|can_|has_|is_(?!valid|none|uuid|empty|active)|guard|protect|must|deny|raise_(?:if|for))|"
                    r"permission|access|member|role|authz|belongs|owner|allowed")
_LOADS = re.compile(r"(?i)^_*(?:get|find|fetch|load|read|list|delete|remove|update|create|add|archive|restore|set|select|query|retrieve|destroy|patch|edit)(?:_|$)")
_LOGIN_ONLY = re.compile(r"(?i)^(?:login_required|jwt_required|token_required|auth_required|fresh_login_required|get_(?:async_)?(?:db|session|settings|redis|cache|logger|client)\w*|"
                         r"\w*(?:oauth2?|bearer|scheme|limiter|rate_?limit|cache|csrf|cors|log|trace|metric|throttle|swagger|doc|response|expect|marshal|transaction|atomic|"
                         r"require_(?:http_methods|GET|POST|safe)|never_cache|api_view|renderer|parser|schema|extend)\w*)$")
# The database itself is limited to one organisation.
_LIMITED = re.compile(rf"(?i)^_*(?:with|for|set|use|switch|as|enter|activate|bind)_(?:current_)?(?:{WIDE}|schema|rls)(?!_settings)|(?<!from_)(?:{WIDE}|schema|rls)_(?:context|session|db|scope|conn\w*|engine)$|(?:^|_)rls")
# Says what happened and decides nothing.
_NOTES = re.compile(r"(?i)^_*(?:log|audit|track|emit|notify|publish|send|enqueue|dispatch|broadcast|record_(?:activity|event|audit)|write_(?:audit|log|event)|create_(?:audit|activity|notification|event))|(?:_log|audit|activity|_event)$")
_START = {"select", "update", "delete", "exists"}
_COND = {"filter", "filter_by", "where", "get", "exclude", "having", "get_or_404", "first_or_404", "one_or_404", "get_or_none", "aget", "afilter", "first", "afirst",
         "get_or_create", "aget_or_create", "update_or_create", "in_bulk", "join", "outerjoin", "join_from", "select_from", "match", "get_by_id", "find_one", "find", "delete_by_id"}
_JOIN = {"join", "outerjoin", "join_from", "select_from"}
_WRITES = {"delete", "adelete", "update", "aupdate", "soft_delete", "hard_delete", "save", "asave", "archive", "restore", "remove", "update_fields", "set", "delete_by_id", "bulk_update"}
_MONGO = {"find_one": False, "find": False, "count_documents": False, "update_one": True, "update_many": True, "delete_one": True, "delete_many": True, "replace_one": True,
          "find_one_and_update": True, "find_one_and_delete": True, "find_one_and_replace": True}
_SQL = {"execute", "fetch", "fetchrow", "fetchval", "fetch_one", "fetch_all", "fetch_val", "fetchone", "fetchall", "raw", "text", "executemany", "query_one", "query_all", "exec_driver_sql"}
_SAME = {"str", "int", "UUID", "ObjectId", "PydanticObjectId", "uuid", "cast", "bindparam", "literal", "list", "set", "tuple", "sorted", "next", "iter", "bool", "dict", "jsonable_encoder",
         "sync_to_async", "run_in_threadpool", "to_thread", "gather", "wait_for"}
_FROM_REQUEST = {"args", "json", "form", "values", "view_args", "data", "POST", "GET", "DELETE", "PUT", "query_params", "path_params", "headers", "get_json", "query_string", "files"}
_DEPENDS = {"Depends", "Security"}
_PLAIN = {"Query", "Path", "Body", "Header", "Form", "Cookie", "File"}
_NOT_SENT = re.compile(r"(?i)session$|^(?:Background\w*|Response|WebSocket|HTTPConnection|Settings|Redis|Connection|Async\w*|Database|Logger)$")


@dataclass
class _Query:
    about: str = ""
    names: set[str] = field(default_factory=set)   # what the record is picked by
    words: set[str] = field(default_factory=set)   # columns named after an organisation
    writes: bool = False

    @property
    def result(self) -> set[str]:
        return {n if n == "who" else f"rec:{n.split(':', 1)[1]}" for n in self.names}


@dataclass
class _Value:
    """What is known about a value: where it came from and what it is."""
    said: frozenset[str] = frozenset()   # "id:x" sent by the caller, "rec:x" looked up by it, "own:x" its organisation, "who" is asking
    kind: str = ""                       # sent, request, module, function, class, object
    query: _Query | None = None
    file: PyFile | None = None
    node: ast.AST | None = None
    env: dict[str, _Value] = field(default_factory=dict)   # an object's attributes, a function's surroundings
    text: str = ""                       # the fixed part of a string
    above: bool = False                  # super()

    @property
    def names(self) -> frozenset[str]:
        return self.said | self.query.result if self.query else self.said


_NOTHING = _Value()


def _key(name: str) -> str:
    return re.sub(r"^x_", "", name.lower().replace("-", "_")) if "-" in name else name


def _sides(names: Iterable[str]) -> set[str]:
    return {n.split(":", 1)[1] for n in names if ":" in n}


class _Look:
    """One route, read from the first guard to the last line."""

    def __init__(self, project: PyProject, path_names: Iterable[str], rename: dict[str, str]):
        self.project, self.rename = project, rename
        self.path = {rename.get(n, n) for n in path_names}
        self.checked: set[str] = set()
        self.changed: set[str] = set()
        self.links: dict[str, str] = {}
        self.queries: list[_Query] = []
        self.blind = ""        # what decides here and can't be read
        self.picking = 0       # inside the conditions of a query
        self.steps = 0
        self.stack: list[ast.AST] = []
        self.ready: dict[int, _Value] = {}   # dependencies that were already looked at
        self.before: dict[tuple, _Value] = {}   # calls that were already followed, by what they were given

    # ---- which ids belong together ---------------------------------------- #
    def root(self, name: str) -> str:
        while self.links.get(name, name) != name:
            name = self.links[name]
        return name

    def tie(self, names: Iterable[str], known: bool = False) -> None:
        """These ids met. With ``known``, they also met who is asking or an organisation."""
        ids = list(names)
        for one in (*ids, *(["*"] if known or any(SCOPE.match(n) for n in ids) else [])):
            self.links[self.root(one)] = self.root(ids[0] if ids else "*")

    def met(self, names: Iterable[str], sure: bool = False) -> None:
        """Ids in one comparison or one check, maybe together with who is asking."""
        names = set(names)
        ids = _sides(names)
        who = "who" in names or sure
        if who:
            self.checked |= {i for i in ids if SCOPE.match(i)}
        if ids:
            self.tie(ids, who)

    # ---- running code ------------------------------------------------------ #
    def run(self, body: list[ast.stmt], env: dict[str, _Value], f: PyFile, branch: bool = False) -> list[_Value]:
        given: list[_Value] = []
        for n in body:
            self.steps += 1
            if self.steps > 4000:
                self.blind = "too long"
                return given
            if isinstance(n, FUNCTION):
                env[n.name] = _Value(kind="function", file=f, node=n, env=env)
            elif isinstance(n, ast.Return):
                if n.value is not None:
                    given.append(self.see(n.value, env, f))
            elif isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                if n.value is not None:
                    value = self.see(n.value, env, f)
                    if isinstance(n, ast.AugAssign):
                        value = _Value(value.names | self.see(n.target, env, f).names)
                    for to in n.targets if isinstance(n, ast.Assign) else [n.target]:
                        self.give(to, value, env, f, branch, n.value)
            elif isinstance(n, (ast.For, ast.AsyncFor)):
                self.give(n.target, _Value(self.see(n.iter, env, f).names), env, f, True)
                given += self.run(n.body, env, f, True) + self.run(n.orelse, env, f, True)
            elif isinstance(n, (ast.With, ast.AsyncWith)):
                for item in n.items:
                    value = self.see(item.context_expr, env, f)
                    if item.optional_vars is not None:
                        self.give(item.optional_vars, value, env, f, branch)
                given += self.run(n.body, env, f, branch)
            elif isinstance(n, ast.Try):
                given += self.run(n.body, env, f, branch)
                for h in n.handlers:
                    given += self.run(h.body, env, f, True)
                given += self.run(n.orelse, env, f, True) + self.run(n.finalbody, env, f, True)
            elif isinstance(n, (ast.If, ast.While)):
                self.see(n.test, env, f)
                given += self.run(n.body, env, f, True) + self.run(n.orelse, env, f, True)
            elif isinstance(n, ast.Match):
                self.see(n.subject, env, f)
                for case in n.cases:
                    given += self.run(case.body, env, f, True)
            elif isinstance(n, (ast.Expr, ast.Assert, ast.Raise, ast.Delete)):
                for child in ast.iter_child_nodes(n):
                    if isinstance(child, ast.expr):
                        self.see(child, env, f)
        return given

    def give(self, to: ast.AST, value: _Value, env: dict[str, _Value], f: PyFile, branch: bool, source: ast.AST | None = None) -> None:
        if isinstance(to, ast.Name):
            if branch and to.id in env and env[to.id].names - value.names:
                value = _Value(value.said | env[to.id].names, value.kind, value.query, value.file, value.node, value.env, value.text)
            env[to.id] = value
        elif isinstance(to, (ast.Tuple, ast.List)):
            parts = source.elts if isinstance(source, (ast.Tuple, ast.List)) and len(source.elts) == len(to.elts) else None
            for i, one in enumerate(to.elts):
                part = self.see(parts[i], env, f) if parts else value
                self.give(one, _named(one, part), env, f, branch)
        elif isinstance(to, (ast.Attribute, ast.Subscript)):
            owner = self.see(to.value, env, f)
            if owner.kind == "object" and isinstance(to, ast.Attribute):
                owner.env[to.attr] = value
            self.changed |= _sides(n for n in owner.names if n.startswith("rec:"))
            if isinstance(to, ast.Subscript):
                self.more_in(to.value, value, env, self.see(to.slice, env, f).text)

    @staticmethod
    def more_in(to: ast.AST, value: _Value, env: dict[str, _Value], key: str = "") -> None:
        """query["org_id"] = org_id, filters.append(Invoice.org_id == org_id)"""
        if isinstance(to, ast.Name) and to.id in env and not env[to.id].query and env[to.id].kind in ("", "sent"):
            old = env[to.id]
            env[to.id] = _Value(old.said | value.names | _own(key, value), old.kind, text=old.text)

    def call(self, fn: _Value, given: list[_Value], named: dict[str, _Value], me: _Value | None = None, deps: bool = False, rest: bool = False) -> _Value:
        """Runs a function of the project with these values. With ``rest``, the caller's own names fill in what is missing."""
        every = (*given, *named.values(), *((me,) if me is not None else ()))
        same = (id(fn.node), id(fn.env) if fn.env else 0, rest, self.picking > 0, tuple(named),
                tuple((v.names, v.kind, id(v.query) if v.query else 0, id(v.node) if v.node else 0, tuple((k, e.names) for k, e in v.env.items()) if v.kind == "object" else v.text) for v in every))
        if same not in self.before or deps:
            self.before[same] = self.follow(fn, given, named, me, deps, rest)
        return self.before[same]

    def follow(self, fn: _Value, given: list[_Value], named: dict[str, _Value], me: _Value | None, deps: bool, rest: bool) -> _Value:
        node = fn.node
        if node in self.stack or len(self.stack) > 9:
            return _Value(frozenset().union(*(v.names for v in (*given, *named.values()))))
        params = [*node.args.posonlyargs, *node.args.args]
        env = dict(fn.env)
        if me is not None and params and not any(last(d) == "staticmethod" for d in node.decorator_list):
            env[params[0].arg] = me
            params = params[1:]
        defaults = dict(zip([p.arg for p in params][::-1], node.args.defaults[::-1], strict=False))
        defaults |= {p.arg: d for p, d in zip(node.args.kwonlyargs, node.args.kw_defaults, strict=True) if d is not None}
        for i, p in enumerate([*params, *node.args.kwonlyargs]):
            if i < len(given) and i < len(params):
                env[p.arg] = given[i]
            elif p.arg in named:
                env[p.arg] = named[p.arg]
            elif deps:
                env[p.arg] = self.asked(p, defaults.get(p.arg), fn.file)
            elif rest:
                env[p.arg] = self.sent(p.arg)
            else:
                env[p.arg] = _named(p, self.typed(p.annotation, fn.file) or _NOTHING)
            if env[p.arg].kind == "" and not env[p.arg].query and (typed := self.typed(p.annotation, fn.file)):
                typed.said = env[p.arg].said
                env[p.arg] = typed
        if node.args.kwarg:
            env[node.args.kwarg.arg] = _Value(kind="sent")
        self.stack.append(node)
        got = self.run(node.body, env, fn.file)
        self.stack.pop()
        if len(got) == 1:
            return got[0]
        best = next((v for v in got if v.query or v.kind in ("object", "function")), _NOTHING)
        if best.query:   # one list for members and an empty one for the rest: any of them may be the one
            for v in got:
                if v.query and v.query is not best.query:
                    best.query.names |= v.query.names
                    best.query.words |= v.query.words
        return _Value(frozenset().union(*(v.names for v in got)), best.kind, best.query, best.file, best.node, best.env)

    # ---- where values come from -------------------------------------------- #
    def typed(self, note: ast.AST | None, f: PyFile) -> _Value | None:
        """An object of a project class, from a type hint."""
        if isinstance(note, ast.Constant) and isinstance(note.value, str):
            note = ast.Name(note.value) if note.value.isidentifier() else None
        if isinstance(note, ast.BinOp):
            note = note.left
        if isinstance(note, ast.Subscript) and last(note.value) in ("Optional", "Annotated"):
            note = note.slice.elts[0] if isinstance(note.slice, ast.Tuple) else note.slice
        found = self.project.view(f, note) if isinstance(note, (ast.Name, ast.Attribute)) else None
        return _Value(kind="object", file=found[0], node=found[1]) if found and isinstance(found[1], ast.ClassDef) else None

    def asked(self, p: ast.arg, default: ast.AST | None, f: PyFile) -> _Value:
        """A parameter FastAPI fills in: a dependency, or what the caller sent."""
        note, home = p.annotation, f
        if isinstance(note, ast.Name) and (alias := self.project.value(f, note.id)):
            home, note = alias
        extra = note.slice.elts[1:] if isinstance(note, ast.Subscript) and last(note.value) == "Annotated" and isinstance(note.slice, ast.Tuple) else []
        for source, at in ((default, f), *((e, home) for e in extra)):
            if isinstance(source, ast.Name) and (value := self.project.value(at, source.id)):
                at, source = value
            if isinstance(source, ast.Call) and last(source.func) in _DEPENDS:
                target = source.args[0] if source.args else next((k.value for k in source.keywords if k.arg == "dependency"), note)
                if isinstance(target, ast.Subscript):
                    target = target.slice.elts[0] if isinstance(target.slice, ast.Tuple) else target
                value = self.depend(target, at)
                if not value.query and value.kind != "object" and (typed := self.typed(p.annotation, f)):
                    typed.said = value.said
                    value = typed
                return _named(p, value)
        kind = last(note) if note is not None else ""
        if kind == "Request":
            return _Value(kind="request")
        if _NOT_SENT.search(kind):
            return _NOTHING
        name = self.rename.get(p.arg, p.arg)
        typed = self.typed(note, home)
        return _Value(kind="sent") if p.arg not in self.rename and name not in self.path and (typed or kind in ("dict", "Dict", "Mapping")) else _Value(frozenset({f"id:{name}"}))

    def depend(self, node: ast.AST, f: PyFile) -> _Value:
        """Runs ``Depends(node)``."""
        name = last(node)
        if _LIMITED.search(name):
            self.blind = name
        fn = self.made(node, f)
        if fn.kind == "object" and (inner := self.method(fn, "__call__")):
            key, run = inner.node, lambda: self.call(inner, [], {}, fn, True)
        elif fn.kind == "function":
            key, run = fn.node, lambda: self.call(fn, [], {}, None, True)
        elif fn.kind == "class":
            key, run = fn.node, lambda: self.make(fn, [], {}, True)
        else:
            self.guard(name)
            return _NOTHING
        if id(key) not in self.ready:
            self.ready[id(key)] = _NOTHING
            self.ready[id(key)] = run()
            if _CHECK.search(name) and not _LOADS.match(name):
                self.mentions(key)
        return self.ready[id(key)]

    def made(self, node: ast.AST, f: PyFile, depth: int = 0) -> _Value:
        """The function or object behind a guard: ``member``, ``require_role("admin")``, ``admin_only = gate("admin")``."""
        if depth > 5:
            return _NOTHING
        if isinstance(node, ast.Call):
            fn = self.made(node.func, f, depth + 1)
            given, named = [self.see(a, {}, f) for a in node.args], {k.arg: self.see(k.value, {}, f) for k in node.keywords if k.arg}
            return self.call(fn, given, named) if fn.kind == "function" else self.make(fn, given, named) if fn.kind == "class" else _NOTHING
        if isinstance(node, ast.Name) and not self.project.find(f, node.id) and (value := self.project.value(f, node.id)):
            return self.made(value[1], value[0], depth + 1)
        return self.see(node, {}, f) if isinstance(node, (ast.Name, ast.Attribute)) else _NOTHING

    def guard(self, name: str) -> None:
        """Something that runs before the route and can't be read."""
        if name and _CHECK.search(name) and not _LOGIN_ONLY.match(name) and not _WHO.match(re.sub(r"^get_", "", name)):
            self.blind = name

    def mentions(self, node: ast.AST) -> None:
        """A guard is taken to check every id of the address it names."""
        words = {n.arg if isinstance(n, ast.arg) else n.id if isinstance(n, ast.Name) else n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else ""
                 for n in ast.walk(node)}
        self.met({f"id:{self.rename.get(w, w)}" for w in words if self.rename.get(w, w) in self.path or SCOPE.match(w)}, True)

    def method(self, thing: _Value, name: str) -> _Value | None:
        """A method of a project class or of what it is built on."""
        todo, seen = [(thing.file, thing.node)], set()
        first = thing.above
        while todo:
            f, c = todo.pop(0)
            if c in seen or not isinstance(c, ast.ClassDef):
                continue
            seen.add(c)
            if not first:
                for n in c.body:
                    if isinstance(n, FUNCTION) and n.name == name:
                        return _Value(kind="function", file=f, node=n)
            first = False
            for b in c.bases:
                if got := self.project.view(f, b.value if isinstance(b, ast.Subscript) else b):
                    todo.append(got)
        return None

    def set_in(self, thing: _Value, name: str) -> tuple[PyFile, ast.AST] | None:
        """What a class gives one of its names: ``queryset = Invoice.objects.all()``."""
        todo, seen = [(thing.file, thing.node)], set()
        while todo:
            f, c = todo.pop(0)
            if c in seen or not isinstance(c, ast.ClassDef):
                continue
            seen.add(c)
            for n in c.body:
                if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None and last(n.targets[0] if isinstance(n, ast.Assign) else n.target) == name:
                    return f, n.value
            todo += [got for b in c.bases if (got := self.project.view(f, b.value if isinstance(b, ast.Subscript) else b))]
        return None

    def make(self, cls: _Value, given: list[_Value], named: dict[str, _Value], deps: bool = False) -> _Value:
        """An object of a project class. Its ``__init__`` says what its attributes are."""
        me = _Value(frozenset().union(*(v.names for v in (*given, *named.values()))), "object", None, cls.file, cls.node, {})
        if start := self.method(cls, "__init__"):
            me.said = frozenset()
            self.call(start, given, named, me, deps)
        else:
            me.env |= named
        return me

    # ---- one expression ---------------------------------------------------- #
    def see(self, n: ast.AST | None, env: dict[str, _Value], f: PyFile) -> _Value:
        if n is None or isinstance(n, ast.Constant):
            return _Value(text=n.value) if n is not None and isinstance(n.value, str) else _NOTHING
        if isinstance(n, ast.Name):
            return self.name(n.id, env, f)
        if isinstance(n, ast.Attribute):
            return self.attribute(n, env, f)
        if isinstance(n, ast.Call):
            return self.called(n, env, f)
        if isinstance(n, (ast.Await, ast.Starred, ast.YieldFrom, ast.Yield)):
            return self.see(n.value, env, f)
        if isinstance(n, ast.NamedExpr):
            value = self.see(n.value, env, f)
            self.give(n.target, value, env, f, False)
            return value
        if isinstance(n, ast.Subscript):
            owner, at = self.see(n.value, env, f), self.see(n.slice, env, f)
            if owner.kind == "sent" and at.text:
                return self.sent(at.text)
            if "who" in owner.said or not owner.kind:
                return _Value(self.owned(owner.names, at.text) | at.names)
            return _Value(owner.names | at.names)
        if isinstance(n, ast.Compare):
            return self.compare(n, env, f)
        if isinstance(n, ast.Lambda):
            return self.see(n.body, {**env, **{a.arg: _NOTHING for a in n.args.args}}, f)
        if isinstance(n, (ast.ListComp, ast.SetComp, ast.GeneratorExp, ast.DictComp)):
            inner = dict(env)
            from_ = frozenset()
            for g in n.generators:
                value = self.see(g.iter, inner, f)
                from_ |= value.names
                self.give(g.target, _Value(value.names), inner, f, False)
                for test in g.ifs:
                    from_ |= self.see(test, inner, f).names
            parts = [n.key, n.value] if isinstance(n, ast.DictComp) else [n.elt]
            return _Value(from_.union(*(self.see(p, inner, f).names for p in parts)))
        if isinstance(n, ast.IfExp):
            self.see(n.test, env, f)
            a, b = self.see(n.body, env, f), self.see(n.orelse, env, f)
            best = a if a.kind or a.query else b
            return _Value(a.names | b.names, best.kind, best.query, best.file, best.node, best.env)
        if isinstance(n, ast.BoolOp):
            values = [self.see(v, env, f) for v in n.values]
            best = next((v for v in values if v.kind or v.query), _NOTHING)
            return _Value(frozenset().union(*(v.names for v in values)), best.kind, best.query, best.file, best.node, best.env)
        if isinstance(n, ast.Dict):
            pairs = [(self.see(k, env, f), self.see(v, env, f)) for k, v in zip(n.keys, n.values, strict=True)]
            return _Value(frozenset().union(*(k.names | v.names | _own(k.text, v) for k, v in pairs)))
        parts = [self.see(c, env, f) for c in ast.iter_child_nodes(n) if isinstance(c, (ast.expr, ast.FormattedValue))]
        return _Value(frozenset().union(*(p.names for p in parts)), text=" ".join(p.text for p in parts if p.text))

    def sent(self, name: str) -> _Value:
        name = _key(name)
        name = self.rename.get(name, name)
        return _Value(frozenset({f"id:{name}"}))

    def name(self, name: str, env: dict[str, _Value], f: PyFile) -> _Value:
        if name in env:
            return env[name]
        if name == "request":
            return _Value(kind="request")
        if name == "g" or name in ("current_user", "current_identity", "flask_session") or (name == "session" and f.imports.get("session", ("",))[0] == "flask"):
            return _Value(frozenset({"who"}))
        if found := self.project.find(f, name):
            return _Value(kind="class" if isinstance(found[1], ast.ClassDef) else "function", file=found[0], node=found[1])
        if (value := self.project.value(f, name)) and value[1] not in self.stack and len(self.stack) < 9:
            self.stack.append(value[1])
            got = self.see(value[1], {}, value[0])
            self.stack.pop()
            return got
        if name in f.imports and (there := self.project.module(f, name)):
            return _Value(kind="module", file=there)
        return _NOTHING

    @staticmethod
    def owned(names: frozenset[str], attr: str) -> frozenset[str]:
        """The names of ``record.attr``: an attribute named after an organisation says whose the record is."""
        return names | {f"own:{n[4:]}" for n in names if n.startswith("rec:")} if attr and _WORD.match(attr) else names

    def attribute(self, n: ast.Attribute, env: dict[str, _Value], f: PyFile) -> _Value:
        owner = self.see(n.value, env, f)
        if owner.kind == "request":
            if n.attr in _FROM_REQUEST:
                return _Value(kind="sent")
            return _Value(frozenset({"who"}))   # request.user, request.state.org
        if owner.kind == "sent":
            return self.sent(n.attr) if n.attr not in ("dict", "model_dump", "data") else owner
        if owner.kind == "view":
            return {"kwargs": _Value(kind="sent"), "request": _Value(kind="request")}.get(n.attr, _NOTHING)
        if owner.kind == "module":
            if got := self.project.find(owner.file, n.attr):
                return _Value(kind="class" if isinstance(got[1], ast.ClassDef) else "function", file=got[0], node=got[1])
            if n.attr in owner.file.values:
                return self.name(n.attr, {}, owner.file)
            package = owner.file.rel.rsplit("/", 1)[0].replace("/", ".")
            there = self.project.file(f"{package}.{n.attr}", owner.file.rel) if owner.file.rel.endswith("__init__.py") else None
            return _Value(kind="module", file=there) if there else _NOTHING
        if owner.kind == "object" and not owner.query:
            if n.attr in owner.env:
                return owner.env[n.attr]
            if n.attr in ("kwargs", "request") and not owner.said:
                return _Value(kind="sent") if n.attr == "kwargs" else _Value(kind="request")
            if got := self.set_in(owner, n.attr):   # current_user.id is still about who asks
                value = self.see(got[1], {}, got[0])
                return _Value(value.said | self.owned(owner.said, n.attr), value.kind, value.query, value.file, value.node, value.env, value.text)
            if (got := self.method(owner, n.attr)) and any(last(d) in ("property", "cached_property") for d in got.node.decorator_list):
                value = self.call(got, [], {}, owner)
                return _Value(value.said | self.owned(owner.said, n.attr), value.kind, value.query, value.file, value.node, value.env)
            return _named(n, _Value(self.owned(owner.said, n.attr)))
        if n.attr in ("objects", "query", "_default_manager", "_base_manager") or re.search(r"(?i)(?:objects|manager)$", n.attr):
            if owner.kind == "class" or (isinstance(n.value, (ast.Name, ast.Attribute)) and last(n.value)[:1].isupper()) or last(n.value) in ("model", "_model", "model_class"):
                return self.start(last(n.value))
        if owner.kind == "class":
            got = self.set_in(owner, n.attr)
            return self.see(got[1], {}, got[0]) if got and isinstance(got[1], ast.Call) else _NOTHING
        return _Value(self.owned(owner.names, n.attr))

    def compare(self, n: ast.Compare, env: dict[str, _Value], f: PyFile) -> _Value:
        nodes = [n.left, *n.comparators]
        sides = [self.see(x, env, f) for x in nodes]
        names = frozenset().union(*(s.names for s in sides))
        column = next((x for x in nodes if isinstance(x, ast.Attribute) and last(x.value)[:1].isupper()), None)
        if column is not None and len(nodes) == 2:   # Invoice.org_id == org_id is a condition for a query
            return _Value(names | _own(column.attr, sides[1 - nodes.index(column)]))
        if not self.picking:
            fixed = [isinstance(x, ast.Constant) or bool(s.text) for x, s in zip(nodes, sides, strict=True)]
            if not any(fixed):
                own = _sides(x for x in names if x.startswith("own:"))
                # Compared with something that can't be followed: it may well say whose this is.
                loose = own | {i for s in sides for i in _sides(x for x in s.names if x.startswith("id:"))} if any(not s.names for s in sides) else own
                self.met(names)
                if loose:
                    self.tie(loose, True)
        return _Value(names)

    # ---- queries ------------------------------------------------------------ #
    def start(self, about: str, writes: bool = False) -> _Value:
        q = _Query(about, writes=writes)
        self.queries.append(q)
        return _Value(query=q)

    def pick(self, q: _Query, parts: list[tuple[str, ast.AST]], env: dict[str, _Value], f: PyFile) -> None:
        """Adds the conditions of ``.filter(…)`` to a query."""
        self.picking += 1
        for key, part in parts:
            value = self.see(part, env, f)
            q.names |= value.names
            if value.kind == "sent" and not isinstance(part, ast.Dict):
                q.words.add("org_id")   # filter(**kwargs): may hold anything
            self.words(q, key, part, value, env, f)
        self.picking -= 1

    def words(self, q: _Query, key: str, part: ast.AST, value: _Value, env: dict[str, _Value], f: PyFile) -> None:
        """The columns a condition names. ``project_id == the id that was sent`` says nothing new."""
        def plain(v: ast.AST | None) -> bool:
            names = self.see(v, env, f).names
            return bool(names) and all(x.startswith("id:") for x in names) and len(names) == 1
        if key:
            if _WORD.match(key) and not plain(part):
                q.words.add(key)
            return
        same: set[int] = set()
        for n in ast.walk(part):
            if isinstance(n, ast.Compare) and len(n.comparators) == 1:
                for a, b in ((n.left, n.comparators[0]), (n.comparators[0], n.left)):
                    if isinstance(a, ast.Attribute) and plain(b):
                        same.add(id(a))
            elif isinstance(n, ast.keyword) and n.arg and _WORD.match(n.arg) and not plain(n.value):
                q.words.add(n.arg)
            elif isinstance(n, ast.Dict):
                q.words |= {k.value for k, v in zip(n.keys, n.values, strict=True) if isinstance(k, ast.Constant) and isinstance(k.value, str) and _WORD.match(k.value) and not plain(v)}
        q.words |= {n.attr for n in ast.walk(part) if isinstance(n, ast.Attribute) and id(n) not in same and _WORD.match(n.attr) and not n.attr[:1].isupper()}

    def sql(self, n: ast.Call, env: dict[str, _Value], f: PyFile) -> _Value | None:
        """``cursor.execute("DELETE FROM invoices WHERE id = %s", [invoice_id])``"""
        values = [self.see(a, env, f) for a in (*n.args, *(k.value for k in n.keywords))]
        if passed := next((v for v in values if v.query), None):
            passed.query.names |= frozenset().union(*(v.said for v in values if not v.query))
            return passed
        text = values[0].text if values else ""
        if not re.search(r"(?i)\b(?:select|update|delete|insert)\b", text):
            return None
        said = frozenset().union(*(v.names for v in values))
        if re.match(r"(?i)\s*insert", text):
            return _Value(said)
        where = re.split(r"(?i)\bwhere\b", text, maxsplit=1)
        about = re.search(r"(?i)\b(?:from|update|into)\s+[\"`]?(?:\w+\.)?(\w+)", text)
        value = self.start(about.group(1) if about else "", bool(re.match(r"(?i)\s*(?:update|delete|with\b.*\b(?:update|delete))\b", text)))
        value.query.names |= said
        columns = set(re.findall(r"\w+", where[1])) if len(where) > 1 else set()
        ids = _sides(said)
        value.query.words |= {c for c in columns | set(re.findall(r"(?i)\bjoin\s+[\"`]?(?:\w+\.)?(\w+)", text)) if _WORD.match(c) and c not in ids}
        return value

    def called(self, n: ast.Call, env: dict[str, _Value], f: PyFile) -> _Value:
        self.steps += 1
        if self.steps > 4000:
            self.blind = "too long"
            return _NOTHING
        name, parts = last(n.func), [("", a) for a in n.args] + [(k.arg or "", k.value) for k in n.keywords]
        owner = self.see(n.func.value, env, f) if isinstance(n.func, ast.Attribute) else None
        if _LIMITED.search(name) and not (owner is not None and owner.query):
            self.blind = name
        if name == "super" and owner is None:
            me = env.get("self", _NOTHING)
            return _Value(me.said, me.kind, None, me.file, me.node, me.env, above=True)

        # --- a query
        if name in _START and (owner is None or last(n.func.value) in ("sa", "sqlalchemy", "sql")) and n.args and name not in env and not self.project.find(f, name):
            value = self.start(last(n.args[0]), name in ("update", "delete"))
            for a in n.args:
                self.see(a, env, f)
            return value
        if name in ("get_object_or_404", "get_list_or_404", "aget_object_or_404") and n.args:
            first = self.see(n.args[0], env, f)
            value = first if first.query else self.start(last(n.args[0]))
            value.query.names |= first.said
            self.pick(value.query, parts[1:], env, f)
            return value
        if owner is not None:
            if name == "query" and n.args and owner.kind not in ("object", "class", "module") and not self.sql_text(n, env, f):
                return self.start(last(n.args[0].value if isinstance(n.args[0], ast.Attribute) and not n.args[0].attr[:1].isupper() else n.args[0]))
            if name in ("get", "get_or_404", "get_one", "one_or_404") and len(n.args) > 1 and not owner.query and _is_model(n.args[0]):   # db.get(Invoice, invoice_id)
                value = self.start(last(n.args[0]))
                self.pick(value.query, parts[1:2], env, f)
                return value
            if name in _SQL and not owner.query and (value := self.sql(n, env, f)):
                return value
            if name in _MONGO and n.args and owner.kind not in ("object", "class"):
                value = self.start(last(n.func.value), _MONGO[name])
                self.pick(value.query, parts[:1], env, f)
                for _, rest in parts[1:]:
                    self.see(rest, env, f)
                return value
            if owner.query:
                return self.more(owner, name, parts, env, f)
            if owner.kind == "class" and not self.method(owner, name) and name in _COND | {"delete", "update"}:   # Invoice.get(id=…), Invoice.find_one(…)
                value = self.start(owner.node.name, name in _WRITES)
                self.pick(value.query, parts, env, f)
                return value
            if owner.kind in ("", "object") and owner.said and name in ("filter", "filter_by", "get", "exclude", "where", "all") and not (owner.kind and self.method(owner, name)) \
                    and isinstance(n.func.value, ast.Attribute) and not (name == "get" and parts and isinstance(parts[0][1], ast.Constant)):
                value = self.start(last(n.func.value))   # org.projects.filter(…)
                value.query.names |= owner.said
                self.pick(value.query, parts, env, f)
                return value
            if owner.kind == "request" and name in _FROM_REQUEST:
                return _Value(kind="sent")
            if owner.kind == "sent":
                if name in ("get", "pop", "getlist", "get_all") and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                    return self.sent(n.args[0].value)
                return owner
        elif name in _SQL and (value := self.sql(n, env, f)):
            return value

        # --- a function of the project, or one from elsewhere
        fn = None
        if owner is None:
            fn = self.name(name, env, f) if name else self.see(n.func, env, f)
        elif owner.kind in ("object", "class"):
            fn = self.method(owner, name)
            if fn is None and owner.kind == "object":
                if name == "get_object":
                    return self.own_object(owner)
                if name == "get_queryset" and (got := self.set_in(owner, "queryset")):
                    return self.see(got[1], {}, got[0])
        elif owner.kind == "module":
            fn = self.attribute(n.func, env, f)
        given, named = [self.see(a, env, f) for a in n.args], {k.arg: self.see(k.value, env, f) for k in n.keywords if k.arg}
        spread = [self.see(k.value, env, f) for k in n.keywords if not k.arg]
        every = [*given, *named.values(), *spread]
        said = frozenset().union(*(v.names for v in every))
        around = said | (owner.names if owner is not None and owner.kind not in ("class", "module") else frozenset())
        if name == "setattr" and given:
            self.changed |= _sides(x for x in given[0].names if x.startswith("rec:"))
        if name in ("delete", "remove", "adelete", "save", "asave", "merge", "update", "destroy", "soft_delete"):
            self.changed |= _sides(x for x in around if x.startswith("rec:"))
        if name in ("append", "extend", "add", "update", "insert", "setdefault") and isinstance(n.func, ast.Attribute):
            self.more_in(n.func.value, _Value(said), env, given[0].text if given else "")
        if _NOTES.search(name):
            return _Value(around)
        check = bool(_CHECK.search(name)) and not self.picking and not (owner is None and name in env)
        if fn is not None and fn.kind in ("function", "class", "object") and fn.node is not None and not (check and not _LOADS.match(name)):
            if fn.kind == "class":
                return self.make(fn, given, named) if not any(v.query for v in every) or self.method(fn, "__init__") else _Value(said, "object", None, fn.file, fn.node, dict(named))
            if fn.kind == "object":
                call = self.method(fn, "__call__")
                return self.call(call, given, named, fn) if call else _Value(said)
            if spread and any(v.kind == "sent" for v in spread):
                self.tie(_sides(said), True)
            me = owner if owner is not None and owner.kind in ("object", "class") and not (owner.kind == "class" and not any(last(d) == "classmethod" for d in fn.node.decorator_list)) else None
            return self.call(fn, given, named, me, rest=any(v.kind == "sent" for v in spread))
        if self.picking:
            return _Value(around, query=next((v.query for v in every if v.query), None))
        if check:
            self.met(around, True)
            return _Value(around)
        if passed := next((v for v in every if v.query), None):
            if len(every) == 1 or not (around - passed.names):
                return passed
        if name in _SAME or name[:1].isupper() or re.search(r"(?i)print|format|render|jsonify|delay|append|add$|info$|debug|warn|error|exception", name):
            return _Value(around)
        ids = _sides(around)
        if len(ids) > 1 or "who" in around:   # may compare them
            self.met(around)
        return _Value(around)

    def sql_text(self, n: ast.Call, env: dict[str, _Value], f: PyFile) -> bool:
        return isinstance(n.args[0], (ast.Constant, ast.JoinedStr)) or bool(self.see(n.args[0], env, f).text)

    def more(self, owner: _Value, name: str, parts: list[tuple[str, ast.AST]], env: dict[str, _Value], f: PyFile) -> _Value:
        """One more step on a query or on the record it found."""
        q = owner.query
        if name in _COND:
            if name in _JOIN:
                q.words |= {w for _, p in parts for x in ast.walk(p) if (w := x.id if isinstance(x, ast.Name) else x.attr if isinstance(x, ast.Attribute) else "") and _WORD.match(_snake(w))}
            else:
                self.pick(q, [(k, p) for k, p in parts if k != "defaults"], env, f)
        elif _CHECK.search(name):
            self.met(owner.names.union(*(self.see(p, env, f).names for _, p in parts)), True)
        else:
            if re.search(rf"(?i){WIDE}|user|visible|accessible|owned|scoped", name):   # .for_org(org), .visible_to(user)
                q.words.add("org_id")
            for _, p in parts:
                self.see(p, env, f)
        q.writes |= name in _WRITES
        return owner

    def own_object(self, view: _Value, key: str = "") -> _Value:
        """``self.get_object()``: the record the address names, out of the view's own list."""
        listed = self.method(view, "get_queryset")
        got = self.set_in(view, "queryset") or self.set_in(view, "model")
        value = self.call(listed, [], {}, view) if listed else self.see(got[1], {}, got[0]) if got else _NOTHING
        if value.query is None:
            if listed or not got:
                self.blind = "get_queryset"
            value = _Value(value.said, query=self.start(last(got[1]) if got else "").query)
        for word in ("lookup_url_kwarg", "pk_url_kwarg", "lookup_field", "slug_url_kwarg"):
            if not key and (said := self.set_in(view, word)) and isinstance(said[1], ast.Constant) and isinstance(said[1].value, str):
                key = said[1].value
        key = self.rename.get(key, key) if key else view.text or "pk"
        value.query.names |= {*value.said, f"id:{key}"}
        for f, rule in self.rules(view):
            if self.method(_Value(kind="object", file=f, node=rule), "has_object_permission"):
                self.met({f"id:{key}"}, True)
        if self.method(view, "check_object_permissions"):
            self.met({f"id:{key}"}, True)
        return value

    def rules(self, view: _Value) -> list[tuple[PyFile, ast.ClassDef]]:
        """The project's own permission classes of a view."""
        got = self.set_in(view, "permission_classes")
        found = []
        for e in ast.walk(got[1]) if got else ():
            if isinstance(e, (ast.Name, ast.Attribute)) and (c := self.project.view(got[0], e)) and isinstance(c[1], ast.ClassDef):
                found.append(c)
            elif isinstance(e, ast.Name) and not c:
                self.guard(e.id if not re.match(r"IsAuth|AllowAny|IsAdmin", e.id) else "")
        return found

    # ---- the answer ---------------------------------------------------------- #
    def answer(self, reads: bool) -> tuple[str, str] | None:
        if self.blind:
            return None
        for q in self.queries:
            ids = _sides(q.names)
            if "who" in q.names:
                self.checked |= {i for i in ids if SCOPE.match(i)}
            if ids:
                self.tie(ids, "who" in q.names or bool(q.words))
        if not self.checked:
            return None
        wide = {s for s in self.checked if (m := SCOPE.match(s)) and m.group(1)}
        for q in self.queries:
            for record in sorted(_sides(n for n in q.names if n.startswith("id:"))):
                narrow = SCOPE.match(record)
                if record in self.checked or not _RECORD.match(record) or PERSON.match(record) or (narrow and not (wide and not narrow.group(1))):
                    continue
                if not (q.writes or reads or record in self.changed) or self.root(record) == self.root("*"):
                    continue
                if re.search(rf"(?i)(?:{WIDE}{'' if wide else '|' + NARROW})s?$", q.about):
                    continue
                return sorted(wide or self.checked)[0], record
        return None


def _own(word: str, value: _Value) -> frozenset[str]:
    """A column named after an organisation, unless it's only compared with an id that was sent."""
    plain = len(value.names) == 1 and all(x.startswith("id:") for x in value.names)
    return frozenset({"own:*"}) if word and _WORD.match(word) and not plain else frozenset()


def _is_model(n: ast.AST) -> bool:
    return last(n)[:1].isupper() or last(n) in ("model", "_model", "model_class", "model_cls")


def _snake(name: str) -> str:
    return re.sub(r"(?<=[a-z])(?=[A-Z])", "_", name).lower()


def _named(node: ast.AST, value: _Value) -> _Value:
    """A value under a name that says it's the signed-in user, or an organisation that was found for them."""
    name = node.arg if isinstance(node, ast.arg) else last(node)
    if (_WHO.match(name) or (_SCOPED_THING.match(name) and not value.names)) and "who" not in value.said:
        return _Value(value.said | {"who"}, value.kind, value.query, value.file, value.node, value.env, value.text)
    return value


def _around(path: str) -> tuple[list[str], dict[str, str]]:
    """The names in an address, and better ones for the vague: /orgs/<slug>/ -> org_slug."""
    names = re.findall(r"[{<](?:\w+:)?(\w+)(?::\w+)?[}>]", path)
    rename = {m.group(2): f"{m.group(1).lower()}_{m.group(2)}"
              for m in re.finditer(rf"(?i)\b({WIDE}|{NARROW})s?/[{{<](?:\w+:)?(id|pk|slug|uuid|key)(?::\w+)?[}}>]/.*[{{<]", path)}
    return names, rename


def function_route(project: PyProject, rel: str, node: ast.AST, path: str, reads: bool, framework: str,
                   guards: Iterable[tuple[str, ast.AST]] = ()) -> tuple[str, str] | None:
    """(the organisation id that is checked, the id that picks a record nobody checked), or None.

    ``guards`` run before the route: (the file they are written in, a dependency, a decorator or a function)."""
    if not _worth_it(project, rel, node, path):
        return None
    f = project.files[rel]
    names, rename = _around(path)
    look = _Look(project, names, rename)
    fn = _Value(kind="function", file=f, node=node)
    if framework == "fastapi":
        for at, g in guards:
            look.asked(ast.arg("_", None), g, project.files[at])
        look.call(fn, [], {}, None, True)
        return look.answer(reads)
    for at, g in guards:
        if isinstance(g, FUNCTION):
            look.call(_Value(kind="function", file=project.files[at], node=g), [], {})
        else:
            _decorator(look, g, project.files[at])
    for d in node.decorator_list:
        _decorator(look, d, f)
    sent = {a.arg: _Value(kind="request") if a.arg == "request" else look.sent(a.arg) for a in (*node.args.args, *node.args.kwonlyargs)}
    look.call(fn, [], sent)
    return look.answer(reads)


def _worth_it(project: PyProject, rel: str, node: ast.AST, path: str) -> bool:
    """Whether the route takes an organisation's id and another one. Most don't, and following code takes time."""
    if rel not in project.files:
        return False
    names = re.findall(r"\w+", path) + [n.arg if isinstance(n, ast.arg) else n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else n.attr if isinstance(n, ast.Attribute) else ""
                                       for n in ast.walk(node)]
    return any(SCOPE.match(_key(n)) for n in names) or bool(_around(path)[1])


def _decorator(look: _Look, d: ast.AST, f: PyFile) -> None:
    """Runs what a decorator puts in front of a route."""
    name = last(d)
    if name == "method_decorator" and isinstance(d, ast.Call) and d.args:
        for inner in d.args[0].elts if isinstance(d.args[0], (ast.List, ast.Tuple)) else [d.args[0]]:
            _decorator(look, inner, f)
        return
    if name in ("route", "get", "post", "put", "patch", "delete", "action", "permission_classes"):
        return
    made = look.made(d, f)
    wrapper = look.call(made, [_NOTHING], {}) if made.kind == "function" else _NOTHING
    if wrapper.kind != "function":   # @decorator that hands back a class, or that lives in a package
        look.guard(name)
        return
    node = wrapper.node
    look.call(wrapper, [], {a.arg: _Value(kind="request") if a.arg in ("request", "req", "self") else look.sent(a.arg) for a in (*node.args.args, *node.args.kwonlyargs)})
    if _CHECK.search(name) and not _LOGIN_ONLY.match(name):
        look.mentions(node)


def class_route(project: PyProject, rel: str, node: ast.ClassDef, path: str, reads: bool, methods: Iterable[str], built_in: str = "") -> tuple[str, str] | None:
    """The same for a class or viewset. ``built_in`` is what the framework does by itself with the record: read or change."""
    f = project.files[rel]
    names, rename = _around(path)
    look = _Look(project, names, rename)
    me = _Value(kind="object", file=f, node=node, env={"kwargs": _Value(kind="sent"), "request": _Value(kind="request")})
    me.text = rename.get(names[-1], names[-1]) if names else ""
    for d in node.decorator_list:
        _decorator(look, d, f)
    for at, rule in look.rules(me):
        it = _Value(kind="object", file=at, node=rule)
        if test := look.method(it, "has_permission"):
            look.call(test, [_Value(kind="request"), _Value(kind="view")], {}, it)
            look.mentions(test.node)
    for name in ("setup", "dispatch", "initial", "check_permissions", "get_permissions", "test_func", "has_permission", *methods):
        if got := look.method(me, name):
            for d in got.node.decorator_list:
                _decorator(look, d, got.file)
            look.call(got, [], {a.arg: _Value(kind="request") if a.arg == "request" else look.sent(a.arg) for a in got.node.args.args[1:] if a.arg != "serializer"}, me)
    if built_in:
        value = look.method(me, "get_object")
        value = look.call(value, [], {}, me) if value else look.own_object(me)
        if value.query:
            value.query.writes |= built_in == "change"
    return look.answer(reads)
