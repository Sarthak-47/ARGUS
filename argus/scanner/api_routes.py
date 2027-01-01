"""API routes that forget to ask who is calling, or whose data it is.

Reads the code of Express, Next.js (route handlers, pages/api and server
actions), NestJS, tRPC, FastAPI, Flask, Django, Spring, Laravel and Rails apps,
and compares each route with the rest of the project:

- **No login check**: a route changes data, nothing on its way there looks at
  who is asking, and other routes in the same project do.
- **No ownership check**: a route does check the login, takes a record's id from
  the address, and then never uses who is signed in, so any account can reach
  any record.
- **Another organisation's record**: a route checks that you belong to the
  organisation you name, then opens a record by an id that nothing ties to it.
- **No login anywhere**: several routes change data and nothing in the project
  checks who is asking.

These come from reading alone, so they are worded as things to check. When the
code can't be followed (a handler that can't be found, a guard set up in a way
this doesn't know), nothing is reported. It never sends a request.
"""

from __future__ import annotations

import ast
import os
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path

from argus.config.defaults import IGNORE_DIRS
from argus.models import Finding, Severity
from argus.scanner.django_routes import django
from argus.scanner.js_source import JS_EXT, Project, arguments, balanced, function, strip_comments
from argus.scanner.node_routes import nest, trpc
from argus.scanner.py_source import FUNCTION, PyProject, last, parse
from argus.scanner.route_readers import laravel, rails, spring
from argus.scanner.scope_match import Find, names_scope, other_scope
from argus.scanner.scope_match_py import function_route

MAX_FILE_BYTES = 1_000_000
_SKIP_DIRS = {"test", "tests", "__tests__", "__mocks__", "e2e", "cypress", "spec", "fixtures", "examples", "example",
              "stories"}

# Anything that suggests the caller is checked. Broad on purpose: a wrong match
# only costs a finding, a missed one costs the reader's trust.
_CHECKS_LOGIN = re.compile(
    r"(?i)auth(?!or(?!iz))|login_?required|log(?:ged)?_?in|require_?(?:user|login|admin|role|session|account|token)|"
    r"\bprotect|current_?user|get_?user\b|get_?me\b|(?:get|server|verify|validate|check|with|require)_?session|"
    r"session\??\.(?:user|get\(\s*['\"]user)|session\[|req(?:uest)?\.(?:user|session)|locals\.\w*user|\bg\.user|"
    r"passport\.|clerk|permission|\bguard|jwt|bearer|token|api_?key|signature|constructEvent|secret|"
    r"is_?admin|access|ensure_?\w*user|\bcan[A-Z_]\w*\(|rate_?limit_?by_?user|identity|principal|middy|withUser")
# The same words in a file's own database session are not a login.
_DB_SESSION = re.compile(r"(?i)\b(?:db_?|async_?)?session(?:_?(?:maker|local|dep))?\b(?!\s*(?:\[|\??\.user))|get_(?:db|session)\b")
# Set up sessions but let everyone through.
_NOT_A_GUARD = re.compile(r"(?i)passport\.(?:initialize|session)\(|cookie\w*\(|(?:express)?session\(\s*\{|"
                          r"clerkMiddleware\(\s*\)|csrf|cors\(|rate_?limit")

_WRITES = re.compile(
    r"\.(?:create|createMany|insert|insertOne|insertMany|insert_one|insert_many|update|updateOne|updateMany|update_one|"
    r"update_many|upsert|delete|deleteOne|deleteMany|delete_one|delete_many|destroy|bulkCreate|save|remove|"
    r"findByIdAnd(?:Update|Delete|Remove)|findOneAnd(?:Update|Delete|Remove|Replace)|replaceOne|"
    r"find_one_and_\w+|add|merge)\s*\("
    r"|(?i:['\"`]\s*(?:insert\s+into|update\s+\w+\s+set|delete\s+from)\b)")
# .delete()/.add()/.create() also belong to Maps, Sets, caches and API clients.
_DATABASE = re.compile(
    r"(?i)prisma|dao\b|\bdb\b|\bdb\.|database|mongoose|sequelize|knex|drizzle|typeorm|repository|\bmodels?\b|\bpool\b|"
    r"\bclient\.query|\.query\(|\.execute\(|cursor|session\.(?:add|commit|delete|exec)|collection\(|objects\.|"
    r"findBy|find_one|findOne|findUnique|\b[A-Z]\w+\.(?:create|update|destroy|deleteOne|updateOne|query)\b|new\s+(?!(?:Weak)?(?:Set|Map)\b|Date|URL|Headers|FormData|Response|NextResponse|Error)[A-Z]\w+\(")
# Row security in the database decides here, which the data rules check covers.
_ROW_SECURITY = re.compile(r"(?i)supabase(?!.*service_?role)|authenticated_?db|\.table\([^)]*\)\s*\.(?:select|update|insert|delete)\(")

# Meant to be open: signing in, being called by another service, or a form.
_OPEN_PATH = re.compile(
    r"(?i)auth|log-?in|log-?out|sign-?(?:in|up|out)|regist|passw|forgot|reset|verif|webhook|hooks?\b|callback|oauth|token|"
    r"refresh|health|ping|status|contact|subscri|newsletter|waitlist|feedback|track|analytics|event|csrf|public|cron|"
    r"inngest|trpc|graphql|uploadthing|stripe|session|otp|invite|vote|view|search|preview|revalidate|setup|seed|guest|"
    r"onboard|account/(?:new|create)|users?/?$")

# Who is asking, used for something: a filter, a comparison, a role.
_USES_IDENTITY = re.compile(
    r"(?i)current_?user|req(?:uest)?\.(?:user|session|auth)|session\??\.user|locals\.\w*user|\bg\.user|(?<![a-z])user_?id|"
    r"(?:current|session|auth|logged_?in|my)_?user|\buid\b|"
    r"owner|author|tenant|\borg(?:anization)?_?(?:id|slug)|team|workspace|member|account_?id|customer_?id|created_?by|"
    r"\brole|admin|permission|authori[sz]|\bcan[A-Z_]\w*\(|policy|belongs|access|scope|has_?object|\bactor|viewer|\bme\b")
_ROLE_GUARD = re.compile(r"(?i)admin|role|permission|authori[sz]e|owner|staff|superuser|scope|policy|access|"
                         r"\bcan[A-Z_]|member|belongs|internal|service|api_?key")
# Reading one of these by id shows somebody's data. A product page doesn't.
_PRIVATE = re.compile(
    r"(?i)\b(?:users?|accounts?|customers?|patients?|orders?|payments?|invoices?|receipts?|messages?|chats?|"
    r"conversations?|documents?|files?|notes?|profiles?|bookings?|reservations?|addresses|tickets?|subscriptions?|"
    r"transactions?|reports?|records?|statements?|contracts?|applications?)\b")


@dataclass
class _Route:
    method: str
    path: str
    file: str
    line: int
    guards: str   # decorators, middleware and parameters: what runs before the handler
    body: str
    guarded: bool = False   # by a router or middleware elsewhere
    session_is_db: bool = False   # "session" here is SQLAlchemy's, not a login
    # For readers that know better than the words in the code:
    writes: bool | None = None
    reads: bool | None = None
    by_id: bool = False     # picks one record by what the caller sends
    shared: bool = False    # the record belongs to nobody in particular
    source: str = ""        # the handler as written, when ``body`` was changed to judge it
    sent: tuple[str, ...] = ()   # local names that hold what the caller sent
    find: Find | None = None     # looks up the functions ``source`` calls
    other: Callable[[], tuple[str, str] | None] | None = None   # Python: the ids ``other_scope`` would give

    @property
    def asks(self) -> bool:
        """Whether anything on the way to this route's data looks at who is calling."""
        text = f"{self.guards}\n{self.body}"
        return self.guarded or _signs(_DB_SESSION.sub(" ", text) if self.session_is_db else text)

    @property
    def name(self) -> str:
        return f"{self.method} {self.path}".strip()


# --------------------------------------------------------------------------- #
# Express and Next.js
# --------------------------------------------------------------------------- #
_EXPRESS = re.compile(r"\b(\w*(?:app|router|routes?|server|api))\s*\.\s*(get|post|put|patch|delete|use)\s*(\()", re.I)
# Has addresses of its own, unlike a middleware file that happens to use a router.
_ROUTER_FILE = re.compile(r"(?i)\b\w*(?:app|rout\w*|server|api)\s*\.\s*(?:get|post|put|patch|delete|use|route)\s*\(\s*['\"`]")
_EXPRESS_CHAIN = re.compile(r"\b(\w+)\s*\.\s*route\s*(\()")


def _line(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _signs(text: str) -> bool:
    return bool(_CHECKS_LOGIN.search(_NOT_A_GUARD.sub(" ", text)))


def _express(project: Project, rel: str) -> tuple[list[_Route], dict[str, str], list[str]]:
    """Routes in one file, the files it mounts with the guards in front of them, and the
    paths it guards for the whole app ("" for every path)."""
    text = project.files[rel]
    routes: list[_Route] = []
    behind: dict[str, str] = {}
    prefixes: list[str] = []
    if not _EXPRESS.search(text) and not _EXPRESS_CHAIN.search(text):
        return [], {}, []
    imports = project.imports(rel)
    in_front: dict[str, list[tuple[int, str]]] = {}  # router -> where a guard was added, and its code

    def before(owner: str, pos: int) -> str:
        return " ".join(code for at, code in in_front.get(owner, []) if at < pos)
    for m in _EXPRESS.finditer(text):
        owner, method, args = m.group(1), m.group(2).lower(), arguments(text, m.start(3))
        if method == "use":
            targets, rest = set(), []
            for arg in args:
                inline = re.search(r"require\(\s*['\"](\.[^'\"]+)", arg)
                target = project.resolve(rel, inline.group(1)) if inline else imports.get(arg.split(".")[0])
                if target and _ROUTER_FILE.search(project.files[target]):
                    targets.add(target)
                elif re.match(r"['\"`]", arg) or re.search(r"(?i)rout(?:es?|er)\b", arg) or _NOT_A_GUARD.match(arg):
                    continue
                # An inline function only guards if it can turn someone away.
                elif not re.search(r"=>|\bfunction\b", arg) or re.search(r"40[13]|redirect|throw|reject|deny", arg):
                    rest.append(arg)
            guard = " ".join(rest)
            at_path = re.match(r"['\"`]([^'\"`]*)", args[0]) if args else None
            if targets:
                for t in targets:
                    behind[t] = f"{behind.get(t, '')} {before(owner, m.start())} {guard}"
            elif not _signs(guard):
                continue
            elif at_path and not re.search(r"(?i)rout", owner):
                prefixes.append(re.split(r"[:*(]", at_path.group(1))[0].rstrip("/"))
            elif re.search(r"(?i)rout", owner):
                in_front.setdefault(owner, []).append((m.start(), guard))
            else:
                prefixes.append("")
            continue
        path = re.match(r"['\"`]([^'\"`]*)", args[0]) if args else None
        if not path or len(args) < 2 or not path.group(1).startswith(("/", ":")):
            continue
        body = project.handler(rel, args[-1], imports)
        if body is not None:
            routes.append(_Route(method.upper(), path.group(1), rel, _line(text, m.start()), 
                                 f"{before(owner, m.start())} {' '.join(args[1:-1])}", body))
    for m in _EXPRESS_CHAIN.finditer(text):  # router.route("/x/:id").get(a).delete(auth, b)
        args = arguments(text, m.start(2))
        path = re.match(r"['\"`]([^'\"`]*)", args[0]) if args else None
        pos, shared = balanced(text, m.start(2)), ""
        while path and (call := re.compile(r"\s*\.\s*(\w+)\s*(\()").match(text, pos)):
            chain = arguments(text, call.start(2))
            pos = balanced(text, call.start(2))
            if call.group(1) == "all":
                shared += " ".join(chain)
            elif call.group(1) in ("get", "post", "put", "patch", "delete") and chain:
                body = project.handler(rel, chain[-1], imports)
                if body is not None:
                    routes.append(_Route(call.group(1).upper(), path.group(1), rel, _line(text, call.start(1)),
                                         f"{before(m.group(1), m.start())} {shared} {' '.join(chain[:-1])}", body))
    return routes, behind, prefixes


def _next(rel: str, text: str) -> list[_Route]:
    """Next.js route handlers, pages/api and server actions."""
    routes: list[_Route] = []
    if m := re.search(r"(?:^|/)app/(.*?)/?route\.[jt]sx?$", rel):
        path = "/" + "/".join(p for p in m.group(1).split("/") if p and not re.match(r"\(.*\)$", p))
        for method in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            if e := re.search(rf"\bexport\s+(?:async\s+)?(?:function\s+|const\s+){method}\b", text):
                if body := function(text, method):
                    routes.append(_Route(method, path, rel, _line(text, e.start()), "", body))
    elif m := re.search(r"(?:^|/)pages/(api/.*?)(?:/index)?\.[jt]sx?$", rel):
        if "export default" in text or "module.exports" in text:
            # One handler for every method: the whole file is what runs.
            method = next((x for x in ("DELETE", "PUT", "PATCH", "POST") if re.search(rf"['\"]{x}['\"]", text)), "GET")
            at = text.find("export default")
            routes.append(_Route(method, "/" + m.group(1), rel, _line(text, max(at, 0)), "", text))
    elif re.match(r"\s*['\"]use server['\"]", text):
        for m in re.finditer(r"\bexport\s+(?:async\s+function|const)\s+(\w+)", text):
            if body := function(text, m.group(1)):
                routes.append(_Route("ACTION", m.group(1), rel, _line(text, m.start()), "", body))
    return routes


# --------------------------------------------------------------------------- #
# Python: FastAPI and Flask
# --------------------------------------------------------------------------- #
_PY_METHODS = {"get", "post", "put", "patch", "delete", "route", "api_route"}


def _python(rel: str, text: str, project: PyProject, behind: dict[str, list[tuple[str, ast.AST]]]) -> tuple[list[_Route], bool]:
    """Routes in one file, and whether it puts a guard in front of the whole app.

    ``behind`` collects the dependencies an app puts in front of the routers of other files."""
    if not re.search(r"\b(?:fastapi|flask|APIRouter|Blueprint)\b", text):
        return [], False
    file = project.files.get(rel)
    tree = file.tree if file else parse(text)
    if not tree:
        return [], False
    routers: dict[str, tuple[str, list[ast.AST]]] = {}   # router -> its part of the address, what it puts in front
    hooks = [n for n in tree.body if isinstance(n, FUNCTION) and any(last(d) in ("before_request", "before_app_request") for d in n.decorator_list)]
    for name, value in file.values.items() if file else ():
        if isinstance(value, ast.Call) and last(value.func) in ("APIRouter", "Blueprint", "FastAPI"):
            keys = {k.arg: k.value for k in value.keywords}
            prefix = keys.get("prefix") or keys.get("url_prefix")
            deps = keys.get("dependencies")
            routers[name] = (prefix.value if isinstance(prefix, ast.Constant) and isinstance(prefix.value, str) else "",
                             list(deps.elts) if isinstance(deps, (ast.List, ast.Tuple)) else [])
    # SQLAlchemy's session is everywhere in these files and says nothing about a login.
    flask_session = bool(re.search(r"from\s+flask\s+import[^\n]*\bsession\b", text))

    def signs(*nodes: ast.AST) -> bool:
        source = " ".join(ast.unparse(n) for n in nodes)
        return _signs(source if flask_session else _DB_SESSION.sub(" ", source))

    whole_app, whole_file, routes = False, False, []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            called = ast.unparse(node.func)
            if signs(*(k.value for k in node.keywords if k.arg == "dependencies")):
                whole_file |= called.endswith("APIRouter")
                whole_app |= called.endswith(("FastAPI", "include_router"))
            if called.endswith("include_router") and node.args and isinstance(node.args[0], ast.Attribute) and file:
                deps = next((k.value for k in node.keywords if k.arg == "dependencies"), None)
                if isinstance(deps, (ast.List, ast.Tuple)) and (there := project.module(file, ast.unparse(node.args[0].value))):
                    behind.setdefault(there.rel, []).extend((rel, d) for d in deps.elts)
            if called.endswith("add_middleware") and signs(*node.args):
                whole_app = True
        if not isinstance(node, FUNCTION):
            continue
        doc = node.body[1:] if ast.get_docstring(node) else node.body
        body = "\n".join(ast.unparse(n) for n in doc)
        for deco in node.decorator_list:
            name = ast.unparse(deco.func if isinstance(deco, ast.Call) else deco)
            if name.endswith((".before_request", ".before_app_request", ".middleware")) and signs(*doc):
                whole_app = True
            if not (isinstance(deco, ast.Call) and "." in name and name.rsplit(".", 1)[-1] in _PY_METHODS and deco.args
                    and isinstance(deco.args[0], ast.Constant) and isinstance(deco.args[0].value, str)
                    and (not deco.args[0].value or deco.args[0].value.startswith("/"))):
                continue
            verb = name.rsplit(".", 1)[-1].upper()
            if verb in ("ROUTE", "API_ROUTE"):
                methods = next((ast.unparse(k.value).upper() for k in deco.keywords if k.arg == "methods"), "GET")
                verb = next((v for v in ("DELETE", "PUT", "PATCH", "POST") if v in methods), "GET")
            guards = " ".join([ast.unparse(node.args), *(ast.unparse(d) for d in node.decorator_list if d is not deco),
                               *(ast.unparse(k.value) for k in deco.keywords if k.arg == "dependencies")])
            route = _Route(verb, deco.args[0].value, rel, node.lineno, guards, body, session_is_db=not flask_session)
            prefix, front = routers.get(name.rsplit(".", 1)[0], ("", []))
            own = next((k.value.elts for k in deco.keywords if k.arg == "dependencies" and isinstance(k.value, (ast.List, ast.Tuple))), [])
            fast = not re.search(r"\bflask\b", text)

            def other(r: _Route = route, node: ast.AST = node, path: str = prefix + route.path, fast: bool = fast,
                      front: list = [*((rel, n) for n in (*front, *own)), *((rel, h) for h in hooks)]) -> tuple[str, str] | None:
                return function_route(project, rel, node, path, r.method == "GET", "fastapi" if fast else "flask", [*behind.get(rel, []), *front])
            route.other = other
            routes.append(route)
    for r in routes:
        r.guarded = whole_file
    return routes, whole_app


# --------------------------------------------------------------------------- #
# Judging a route
# --------------------------------------------------------------------------- #
_HAS_ID = re.compile(r"(?i)[:\[{<][^/\]}>]*(?:id|uuid|slug|key|number)\s*[\]}>]?")
_DECLARES = re.compile(
    r"(?:\b(?:const|let|var)\s+)?(\{[^{}=]*\}|\[[^\]=]*\]|\b[A-Za-z_]\w*)\s*(?::\s*[\w<>\[\]| .]+)?=(?![=>])\s*([^;\n]+)[;\n]?")

# In Python, "user=current_user" inside a call is an argument, not a variable.
_DECLARES_PY = re.compile(r"(?m)^\s*([A-Za-z_][\w, ]*?)\s*(?::[^=\n]+)?=(?!=)\s*([^\n]+)$")


def _ignores_identity(path: str, body: str, python: bool = False) -> bool:
    """True when who is signed in is at most looked up and tested for being there."""
    names: set[str] = set()
    # An id taken from the address says which record, not who is asking.
    body = re.sub(r"\b(?:req(?:uest)?|ctx|context)\.(?:params|query|body|view_args)\b\??(?:\.\w+|\[[^\]]*\])?", " ", body)
    for m in re.finditer(r"[:\[{<](?:\w+:)?(\w+)", path):
        body = re.sub(rf"\b{re.escape(m.group(1))}\b", " ", body)

    def note(m: re.Match) -> str:
        if not re.search(r"(?i)auth|session|current_?user|req(?:uest)?\.user|get_?user|\buser(?:_?id)?\b", m.group(2)):
            return m.group()
        if _WRITES.search(m.group(2)) or re.search(r"(?i)\bwhere\b|find", m.group(2)):
            return m.group()
        names.update(re.findall(r"[A-Za-z_]\w*", m.group(1)))
        return " "

    text = (_DECLARES_PY if python else _DECLARES).sub(note, body)
    # "if (!session?.user)", "if not user:", "user === null"
    text = re.sub(r"(?:!|\bnot\s+)\s*[\w.?]+(?![\w.?(])|[\w.?]+\s*(?:===?|is)\s*(?:null|undefined|None)", " ", text)
    text = re.sub(r"(['\"])(?:(?!\1)[^\\\n]|\\.)*\1", lambda m: m.group() if ":" in m.group() or "=" in m.group() else " ",
                  text)
    return not _USES_IDENTITY.search(text) and not any(re.search(rf"\b{re.escape(n)}\b", text) for n in names)


# Spring, Laravel and Rails usually go through a service or a record's own methods.
_SERVER_FILE = (".java", ".php", ".rb")
_SERVER_WRITES = re.compile(
    r"\b\w*(?i:service|repository|repo|mapper|dao|manager)\s*\.\s*(?:save|create|update|delete|remove|add|insert|edit|modify|set|change|store)\w*\s*\("
    r"|\.(?:create|update|delete|save|forceDelete|destroy|insert|updateOrCreate|firstOrCreate|sync|attach|detach)!?\s*\("
    r"|\.(?:save|create|update|destroy|delete|update_attributes?|update_columns?|destroy_all|update_all|delete_all)!?(?=[\s(]|$)", re.M)
_SERVER_READS = re.compile(r"\b[A-Z]\w+\.find\w*\b|\b\w*(?i:service|repository|repo|mapper|dao)\s*\.\s*(?:find|get|select|load|query)\w*\s*\(")


def _changes_data(route: _Route) -> bool:
    if route.method in ("GET", "QUERY"):
        return False
    if route.writes is not None:
        return route.writes
    if route.file.endswith(_SERVER_FILE):
        return bool(_SERVER_WRITES.search(route.body))
    return bool(_WRITES.search(route.body) and _DATABASE.search(route.body))


def _reads_data(route: _Route) -> bool:
    if route.reads is not None:
        return route.reads
    return bool((_SERVER_READS if route.file.endswith(_SERVER_FILE) else _DATABASE).search(route.body))


def judge(routes: list[_Route], whole_app: bool = False, project: Project | None = None) -> list[Finding]:
    checked = [r for r in routes if r.asks]
    unchecked = [r for r in routes if not r.asks and _changes_data(r)
                 and not _ROW_SECURITY.search(r.body) and not _OPEN_PATH.search(r.path)
                 and not re.search(r"(?i)passw|bcrypt|argon2|hash", r.body)]  # signing up comes before signing in
    found: list[Finding] = []
    if whole_app:
        checked, unchecked = routes, []
    # A check that only following the code can see: it says more than the name of a guard.
    seen = [(r, ids) for r in unchecked if r.other and (ids := _other_scope(r, project))]
    unchecked = [r for r in unchecked if all(r is not s for s, _ in seen)]
    if unchecked and not checked:
        if len(unchecked) >= 3:
            first = unchecked[0]
            found.append(Finding(
                title="No route in this app checks who is asking",
                severity=Severity.MEDIUM, category="access-control", detector="api-routes:no-login-anywhere",
                file=first.file, line=first.line, evidence=_listed(unchecked),
                description=f"{len(unchecked)} routes change data, and none of the routes Argus could read looks at who "
                            "is calling. Anyone who can reach the app can use them. If it only runs on your machine or "
                            "sits behind something that checks logins, that's fine.",
                fix="Add a login check in front of these routes, once for the whole router rather than one by one.",
                cwe="CWE-306", confidence="low", metadata={"routes": [r.name for r in unchecked]}))
    else:
        for file, group in _by_file(unchecked):
            found.append(Finding(
                title=f"{_what(group[0])} changes data without checking who is asking" if len(group) == 1 else
                      f"{len(group)} routes in {file.rsplit('/', 1)[-1]} change data without checking who is asking",
                severity=Severity.MEDIUM, category="access-control", detector="api-routes:no-login",
                file=file, line=group[0].line, evidence=_listed(group),
                description="Nothing on the way to this code looks at who is calling, while other routes in this "
                            "project do. " + ("A server action is a public address: anyone can call it, not only your "
                                              "own pages." if group[0].method == "ACTION" else
                                              "If it's meant to be open, you can ignore this."),
                fix="Check the login before changing anything, the same way your other routes do.",
                cwe="CWE-306", confidence="medium", metadata={"routes": [r.name for r in group]}))
    no_owner = [r for r in checked if (r.by_id or _HAS_ID.search(r.path if r.method != "ACTION" else "")) and not r.shared
                and (_changes_data(r) or (r.method in ("GET", "QUERY") and _PRIVATE.search(_subject(r)) and _reads_data(r)))
                and not _ROLE_GUARD.search(r.guards) and not re.search(r"(?i)admin", r.path + r.file)
                and not _ROW_SECURITY.search(r.body) and not _OPEN_PATH.search(r.path) and _ignores_identity(r.path, r.body, r.file.endswith(".py"))]
    if whole_app:  # the guard may well check more than the login
        no_owner = [r for r in no_owner if r.guarded or _signs(r.guards)]
    for file, group in _by_file(no_owner):
        found.append(Finding(
            title=f"{_what(group[0])} doesn't check whose record it is" if len(group) == 1 else
                  f"{len(group)} routes in {file.rsplit('/', 1)[-1]} don't check whose record it is",
            severity=Severity.MEDIUM, category="access-control", detector="api-routes:no-owner",
            file=file, line=group[0].line, evidence=_listed(group),
            description="The login is checked, but the record is picked only by the id that was sent and nothing "
                        "compares it with who is signed in. Someone with any account could try other ids and reach "
                        "other people's records. If every user may do this, you can ignore it.",
            fix="Look the record up by its id and its owner together, for example where id = the id that was sent "
                "and user_id = the signed-in user, and answer 404 when nothing matches.",
            cwe="CWE-639", confidence="medium", metadata={"routes": [r.name for r in group]}))
    told = {id(r) for r in (*unchecked, *no_owner)}
    told |= {id(r) for r, _ in seen}
    other = seen + [(r, ids) for r in routes if id(r) not in told and (r.other or r.file.endswith(JS_EXT)) and (ids := _other_scope(r, project))]
    for file, group in _by_file([r for r, _ in other]):
        scope, record = next(ids for r, ids in other if r is group[0])
        found.append(Finding(
            title=f"{_what(group[0])} may open another organisation's record" if len(group) == 1 else
                  f"{len(group)} routes in {file.rsplit('/', 1)[-1]} may open another organisation's record",
            severity=Severity.MEDIUM, category="access-control", detector="api-routes:other-scope",
            file=file, line=group[0].line, evidence=_listed(group),
            description=f"The code checks {scope}, but then picks the record by {record} alone. The caller chooses both, "
                        f"so someone can send their own {scope} with the {record} of a record that belongs to somebody "
                        "else. If the database or another layer ties the two together, you can ignore it.",
            fix=f"Look the record up by {record} and {scope} together, and answer 404 when nothing matches.",
            cwe="CWE-639", confidence="medium", metadata={"routes": [r.name for r in group]}))
    return found


def _other_scope(r: _Route, project: Project | None = None) -> tuple[str, str] | None:
    if r.other:
        return None if _ROW_SECURITY.search(r.body) or re.search(r"(?i)admin", r.path + r.file) else r.other()
    code = r.source or r.body
    if not names_scope(r.path + code + r.body) or _ROW_SECURITY.search(code) or re.search(r"(?i)admin", r.path + r.file):
        return None
    in_path = re.findall(r"[:\[{](?:\.{3})?(\w+)", r.path) if r.method not in ("ACTION", "MUTATION", "QUERY") else []
    names = r.sent or (re.findall(r"(\w+)\s*\??\s*:\s*(?:string|number)\b", code.split("{", 1)[0]) if r.method == "ACTION" else ())
    # requireOrgRole in front of /orgs/:orgId/… looks at that id
    checked = in_path if re.search(r"(?i)org(?:ani[sz]ation)?|team|workspace|tenant|project|member|role|permission|access", r.guards) else ()
    if project is None or r.find:
        return other_scope(code, names, checked, r.method in ("GET", "QUERY"), r.find)
    # A handler often lives in another file than its route.
    near = [r.file, *project.imports(r.file).values()]
    home = next((f for f in near if r.body in project.files[f] or code in project.files[f]), r.file)
    return other_scope(code, names, checked, r.method in ("GET", "QUERY"), _finder(project, home))


def _finder(project: Project, rel: str) -> Find:
    """Looks up functions by the name they have in this file."""
    imports = project.imports(rel)

    def find(name: str) -> tuple[str, Find] | None:
        first, _, rest = name.partition(".")
        target = imports.get(first, "" if rest else rel)
        source = function(project.files[target], rest or first) if target else None
        return (source, _finder(project, target)) if source else None
    return find


def _subject(r: _Route) -> str:
    """What a route is about: its address, and its file for "/:id" in orderRoutes.js."""
    if re.search(r"(?i)[:\[{<](?:\w+:)?(?:user|account|customer|owner|patient)_?id", r.path):
        return "user"
    words = re.sub(r"[:\[{<][^/]*", " ", r.path)
    if not re.search(r"[a-z]{3}", words):
        words = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", r.file.rsplit("/", 1)[-1])
    return re.sub(r"[_.\-]", " ", words)


def _what(r: _Route) -> str:
    return {"ACTION": f"The {r.path} server action", "MUTATION": f"The {r.path} mutation", "QUERY": f"The {r.path} query"}.get(r.method, r.name)


def _listed(routes: list[_Route]) -> str:
    shown = ", ".join(f"{r.path}()" if r.method == "ACTION" else r.name for r in routes[:10])
    return shown + (f" and {len(routes) - 10} more" if len(routes) > 10 else "")


def _by_file(routes: list[_Route]) -> Iterator[tuple[str, list[_Route]]]:
    groups: dict[str, list[_Route]] = {}
    for r in sorted(routes, key=lambda r: (r.file, r.line)):
        groups.setdefault(r.file, []).append(r)
    yield from groups.items()


def scan_api_routes(root: Path) -> list[Finding]:
    """Read every route under ``root`` and report the ones that stand out."""
    root = Path(root)
    js: dict[str, str] = {}
    routes: dict[str, list[_Route]] = {"js": [], "py": []}
    whole = {"js": False, "py": False}
    python: dict[str, str] = {}
    server: dict[str, dict[str, str]] = {ext: {} for ext in _SERVER_FILE}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS and d.lower() not in _SKIP_DIRS)
        for fn in sorted(filenames):
            low = fn.lower()
            if not low.endswith((*JS_EXT, ".py", *_SERVER_FILE)) or re.search(r"\.(?:test|spec|min|d)\.\w+$|^test_|_test\.py$", low):
                continue
            path = Path(dirpath) / fn
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(path.relative_to(root)).replace("\\", "/")
            if low.endswith(_SERVER_FILE):
                server[path.suffix.lower()][rel] = text
            elif low.endswith(".py"):
                python[rel] = text
            else:
                js[rel] = strip_comments(text)
    py = PyProject({rel: text for rel, text in python.items() if "/migrations/" not in rel})
    behind_py: dict[str, list[tuple[str, ast.AST]]] = {}
    for rel, text in python.items():
        got, guards = _python(rel, text, py, behind_py)
        routes["py"] += got
        whole["py"] |= guards
    project, prefixes = Project(root, js), []
    mounts: dict[str, dict[str, str]] = {}
    for rel, text in js.items():
        if re.search(r"(?:^|/)(?:middleware|proxy)\.[jt]s$", rel) and "next" in text and _signs(text):
            whole["js"] = True
        nexts = _next(rel, text)
        got, targets, paths = ([], {}, []) if nexts else _express(project, rel)
        routes["js"] += nexts + got
        prefixes += paths
        mounts[rel] = targets
    behind: dict[str, str] = {}

    def pass_down(rel: str, guard: str, seen: tuple[str, ...]) -> None:
        """A guard on a router covers the routers mounted inside it."""
        for target, own in mounts.get(rel, {}).items():
            if target not in seen and len(seen) < 6:
                behind[target] = f"{behind.get(target, '')} {guard} {own}"[:4000]
                pass_down(target, f"{guard} {own}"[:4000], (*seen, target))

    mounted = {t for targets in mounts.values() for t in targets}
    for rel in mounts:
        if rel not in mounted:
            pass_down(rel, "", (rel,))
    whole["js"] |= "" in prefixes
    for r in routes["js"]:
        r.guards = f"{behind.get(r.file, '')} {r.guards}"
        r.guarded |= any(p and r.path.startswith(p) for p in prefixes)
    for ext, read in ((".java", spring), (".php", laravel), (".rb", rails)):
        routes[ext], whole[ext] = read(server[ext], _Route)
    routes["django"], whole["django"] = django(py, _Route)
    routes["nest"], whole["nest"] = nest(js, _Route)
    routes["trpc"], whole["trpc"] = trpc(project, _Route), False
    return [f for lang in routes for f in judge(routes[lang], whole[lang], project)]
