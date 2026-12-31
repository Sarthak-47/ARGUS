"""Routes of NestJS and tRPC apps, for ``api_routes`` to judge.

A NestJS controller usually hands the work to a service, so the call is followed
there. A tRPC procedure is built from another one that may check the login, so
that is followed back to where it's defined. What can't be followed is left out.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterator

from argus.scanner.js_source import Project, arguments, balanced, function

_LOGIN, _ROLE = " login_required ", " login_required permission "

_STORE = r"(?i:\w*repo(?:sitory)?|\w*model|\w*prisma\w*|\w*db|em|\w*entityManager|manager|\w*dao|knex|\w*collection|tx|trx|\w*drizzle|dataSource)"
_WRITES = re.compile(
    _STORE + r"\??(?:\.\w+)?\s*\.\s*(?:create|insert|update|upsert|delete|destroy|save|remove|soft(?:Delete|Remove)|persist|replaceOne|"
    r"findByIdAnd|findOneAnd)\w*\s*(?:<[^>()]*>)?\(|(?<!this)\.(?:save|remove|deleteOne)\(\)|"
    r"(?i:['\"`]\s*(?:insert\s+into|update\s+\w+\s+set|delete\s+from)\b)")
_READS = re.compile(_STORE + r"\??(?:\.\w+){0,2}\s*\.\s*(?:find|get|select|query|fetch|load)\w*\s*(?:<[^>()]*>)?\(|" + _STORE + r"\.(?:select|query)\b")


def _make(route: Callable, verb: str, path: str, rel: str, line: int, guards: str, body: str, by_id: bool = False):
    r = route(verb, path, rel, line, guards, body)
    r.writes, r.reads, r.by_id = bool(_WRITES.search(body)), bool(_READS.search(body)), by_id
    return r


def _string(said: str) -> str:
    m = re.match(r"\s*['\"`]([^'\"`]*)", said)
    return m.group(1) if m else ""


def _join(*parts: str) -> str:
    return re.sub(r"/{2,}", "/", "/" + "/".join(parts)).rstrip("/") or "/"


# --------------------------------------------------------------------------- #
# NestJS
# --------------------------------------------------------------------------- #
Decorators = list[tuple[str, str]]
_WHO = re.compile(r"(?i)user|auth|session|account|principal|identity|^me$|tenant|member")
_SENT = {"Param", "Body", "Query", "Res", "Response", "UploadedFile", "UploadedFiles", "Ip", "HostParam", "Headers", "Next", "Req", "Request"}
_OPEN = re.compile(r"(?i)^(?:is|allow|make)?_?(?:public|anonymous|unauthenticated)\w*$|^(?:skip|no|without)_?auth\w*$|^allowUnauth\w*$")
_RIGHTS = re.compile(r"(?i)role|permission|polic|abilit|\bacl|scope|owner|admin|^can[A-Z_]|access|grant|right")
_PLAIN_GUARD = re.compile(r"(?i)^\w*(?:auth|jwt|login|loggedin|session|passport|bearer|token|firebase|clerk)\w*$")
_NOT_LOGIN = re.compile(r"(?i)thrott|rate|optional|captcha|csrf|public|maintenance")


def _decorator(text: str, at: int) -> tuple[str, str, int]:
    """The decorator at ``at``: its name, its arguments and where it ends."""
    m = re.compile(r"@([\w.]+)\s*(?:<[^>()]*>)?\s*").match(text, at)
    if not m:
        return "", "", at + 1
    end = balanced(text, m.end()) if text[m.end():m.end() + 1] == "(" else m.end()
    return m.group(1).split(".")[-1], text[m.end() + 1:end - 1] if end > m.end() else "", end


def _members(text: str, brace: int) -> Iterator[tuple[str, Decorators, str, str, int]]:
    """The methods of the class whose body opens at ``brace``: name, decorators, parameters, code, position."""
    end, i, decorators = balanced(text, brace) - 1, brace + 1, []
    name = re.compile(r"(?:(?:public|private|protected|static|async|override|get|set)\s+)*([\w$]+)\s*(?:<[^>()]*>)?\s*(?=\()")
    while i < end:
        if text[i].isspace() or text[i] in ";,":
            i += 1
        elif text[i] == "@":
            word, args, i = _decorator(text, i)
            decorators.append((word, args))
        elif m := name.match(text, i):
            closes = balanced(text, m.end())
            j, angle = closes, 0
            while j < end and not (text[j] == "{" and angle == 0 and text[closes:j].rstrip()[-1:] not in (":", "|", "&")):
                if text[j] == ";":
                    break
                if text[j] in "{([":
                    j = balanced(text, j)
                    continue
                angle += (text[j] == "<") - (text[j] == ">" and text[j - 1] != "=")
                j += 1
            stop = balanced(text, j) if text[j:j + 1] == "{" else j + 1
            yield m.group(1), decorators, text[m.end() + 1:closes - 1], text[j:stop], m.start(1)
            i, decorators = stop, []
        else:  # a property
            while i < end and text[i] not in ";\n":
                i = balanced(text, i) if text[i] in "([{'\"`" else i + 1
            decorators = []


class _Classes:
    """Every class of the project, read when it's asked for."""

    def __init__(self, files: dict[str, str]):
        self.files, self.read = files, {}
        self.params: dict[tuple[str, str], str] = {}
        self.at: dict[str, tuple[str, int]] = {}
        for rel, text in files.items():
            for m in re.finditer(r"\bclass\s+(\w+)[^{;]*\{", text):
                self.at.setdefault(m.group(1), (rel, m.end() - 1))

    def __call__(self, name: str) -> tuple[dict[str, str], dict[str, str]]:
        """(method -> code, injected name -> class)"""
        if name not in self.read:
            methods, given = {}, {}
            if name in self.at:
                rel, brace = self.at[name]
                for method, _, params, code, _ in _members(self.files[rel], brace):
                    methods[method] = code
                    self.params[name, method] = params
                    if method == "constructor":
                        given = self.given(params)
            self.read[name] = methods, given
        return self.read[name]

    def finder(self, name: str) -> Callable:
        """Looks up what the code of this class calls: this.check(…), this.invoices.remove(…)"""
        def find(called: str):
            *owner, method = called.removeprefix("this.").split(".")
            kind = self(name)[1].get(owner[0], "") if owner else name
            code = self(kind)[0].get(method) if called.startswith("this.") and kind else None
            return (f"{method}({self.params[kind, method]}) {code}", self.finder(kind)) if code else None
        return find

    @staticmethod
    def given(params: str) -> dict[str, str]:
        return dict(re.findall(r"(\w+)\s*\??:\s*(\w+)", re.sub(r"@\w+\([^()]*(?:\([^()]*\)[^()]*)*\)", " ", params)))

    def follow(self, code: str, given: dict[str, str], methods: dict[str, str], depth: int = 0, seen: frozenset = frozenset()) -> str:
        """``code`` and what it calls on ``this`` and on the services it was given."""
        out = [code]
        if depth < 3:
            for owner, called in set(re.findall(r"\bthis\.(?:(\w+)\s*\.\s*)?(\w+)\s*(?:<[^>()]*>)?\(", code)):
                kind = given.get(owner) if owner else ""
                there, theirs = self(kind) if kind else (methods, given) if not owner else ({}, {})
                key = (kind or "", called)
                if called in there and key not in seen:
                    seen |= {key}
                    out.append(self.follow(there[called], theirs, there, depth + 1, seen))
        return "\n".join(out)


def _markers(files: dict[str, str]) -> dict[str, str]:
    """The project's own decorators and how they're made."""
    out: dict[str, str] = {}
    for text in files.values():
        if re.search(r"\b(?:SetMetadata|applyDecorators|createDecorator)\b", text):
            for name in re.findall(r"\b(?:const|function)\s+(\w+)", text):
                code = function(text, name) or ""
                if re.search(r"\b(?:SetMetadata|applyDecorators|createDecorator)\b", code):
                    out.setdefault(name, code)
    return out


def _login_only(code: str, args: str) -> bool:
    """A decorator that says how to log in, such as which kind of token, and nothing about rights."""
    if _RIGHTS.search(code) or _RIGHTS.search(args):
        return False
    return not any(_ROLE in _asked([("UseGuards", code[m.end() + 1:balanced(code, m.end()) - 1])], {})[0]
                   for m in re.finditer(r"\bUseGuards\s*(?=\()", code))


def _asked(decorators: Decorators, markers: dict[str, str]) -> tuple[str, bool]:
    """(what these decorators check, whether they open the route to everyone)"""
    said, is_open = "", False
    for name, args in decorators:
        if name.startswith("Api"):  # documentation
            continue
        if name == "UseGuards":
            for guard in re.findall(r"\b([A-Za-z_]\w*)", re.sub(r"\([^()]*\)|\bnew\b", " ", args)):
                if not _NOT_LOGIN.search(guard):
                    said += _LOGIN if _PLAIN_GUARD.match(guard) and not _RIGHTS.search(guard) else _ROLE
        elif _OPEN.match(name):
            is_open = True
        elif _RIGHTS.search(name):
            said += _ROLE
        elif re.match(r"(?i)auth|require|login|jwt|protect", name):
            said += _ROLE if args.strip() and not (name in markers and _login_only(markers[name], args)) else _LOGIN
    return said, is_open


def _middleware(files: dict[str, str]) -> list[tuple[str, str]]:
    """What ``consumer.apply(AuthMiddleware).forRoutes(…)`` covers: (path or controller, verb), "" for any."""
    out = []
    for text in files.values():
        for m in re.finditer(r"\.apply\s*(?=\()", text):
            if not _PLAIN_GUARD.match(re.sub(r"\W", "", " ".join(arguments(text, m.end())))):
                continue
            after = balanced(text, m.end())
            routes = re.compile(r"(?:\s*\.exclude\s*\((?:[^()]|\([^()]*\))*\))?\s*\.forRoutes\s*(?=\()").match(text, after)
            for arg in arguments(text, routes.end()) if routes else []:
                path = re.search(r"path\s*:\s*['\"`]([^'\"`]*)", arg)
                verb = re.search(r"RequestMethod\.(\w+)", arg)
                out.append((path.group(1) if path else _string(arg) or arg, "" if not verb or verb.group(1) == "ALL" else verb.group(1)))
    return out


def nest(files: dict[str, str], route: Callable) -> tuple[list, bool]:
    files = {r: t for r, t in files.items() if r.endswith(".ts")}
    if not any("@nestjs/" in t for t in files.values()):
        return [], False
    classes, routes, covered = _Classes(files), [], _middleware({r: t for r, t in files.items() if "forRoutes" in t})
    whole, markers = False, _markers(files)
    for text in files.values():
        for name in re.findall(r"APP_GUARD\s*,\s*use(?:Class|Existing)\s*:\s*(\w+)|useGlobalGuards\s*\(\s*new\s+(\w+)", text):
            whole |= bool(_PLAIN_GUARD.match("".join(name)) and not _NOT_LOGIN.search("".join(name)))
    for rel, text in files.items():
        for m in re.finditer(r"(?m)^[ \t]*(?:export\s+)?(?:default\s+)?(?:abstract\s+)?class\s+(\w+)[^{;]*\{", text) if "@Controller" in text else ():
            # Decorators start after whatever came before; "\n})" closes one of their own.
            ends = [e.end() for e in re.finditer(r"\n\}[ \t]*;?[ \t]*(?=\n)|;[ \t]*(?=\n)", text[:m.start()])]
            above, i = [], ends[-1] if ends else 0
            while (i := text.find("@", i)) != -1 and i < m.start():
                name, args, i = _decorator(text, i)
                above.append((name, args))
            at = next((args for name, args in above if name == "Controller"), None)
            if at is None:
                continue
            base = _string(at) or next(iter(re.findall(r"path\s*:\s*['\"`]([^'\"`]*)", at)), "")
            class_said, class_open = _asked(above, markers)
            methods, given = classes(m.group(1))
            if classes.at.get(m.group(1)) != (rel, m.end() - 1):
                continue  # another class has this name
            for name, decorators, params, code, pos in _members(text, m.end() - 1):
                hit = next(((d, a) for d, a in decorators if d in ("Get", "Post", "Put", "Patch", "Delete", "All")), None)
                if hit is None:
                    continue
                said, is_open = _asked(decorators, markers)
                verb, path = "POST" if hit[0] == "All" else hit[0].upper(), _join(base, _string(hit[1]))
                body, sent = classes.follow(code, given, methods), []
                for p in arguments(f"({params})", 0):
                    who, args, stop = _decorator(p, 0) if p.startswith("@") else ("", "", 0)
                    if who in ("Param", "Query") and args.strip():
                        sent += re.findall(r"^\s*(\w+)", p[stop:])
                    if who and who not in _SENT and _WHO.search(who):
                        said += _LOGIN if not args.strip() else ""
                        for word in re.findall(r"\w+", p[stop:].split(":")[0]):
                            body = re.sub(rf"(?<!\.)\b{word}\b", "current_user", body)
                r = _make(route, verb, path, rel, text.count("\n", 0, pos) + 1, class_said + said, body)
                r.sent, r.source, r.find = tuple(sent), code, classes.finder(m.group(1))
                r.guarded = (whole and not (is_open or class_open)) or any(
                    w in ("*", m.group(1)) or ((not v or v == verb) and _covers(w, path)) for w, v in covered)
                routes.append(r)
    return routes, whole


def _covers(pattern: str, path: str) -> bool:
    want = re.sub(r":\w+", ":", pattern.strip("/"))
    have = re.sub(r":\w+", ":", path.strip("/"))
    return have == want or ("*" in want and have.startswith(want.split("*")[0].rstrip("(/{")))


# --------------------------------------------------------------------------- #
# tRPC
# --------------------------------------------------------------------------- #
_PROCEDURE = re.compile(r"\b(\w+)\s*(?::|=)\s*((?:\w+\.)?\w*[pP]rocedure)\b(?=\s*\.)")
_BUILDER = re.compile(r"\b(?:const|let)\s+(\w*[pP]rocedure\w*)\s*(?::[^=\n]+)?=\s*")
# const withRole = (role: Role) => protectedProcedure.use(…): a function that makes a procedure
_MAKER = re.compile(r"\b(?:(?:const|let)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:<[^>()]*>\s*)?|function\s+(\w+)\s*(?:<[^>()]*>)?\s*)(?=\()")
_MADE = re.compile(r"\b(\w+)\s*(?::|=)\s*(?:\w+\.)?(\w+)\s*(?=\()")
_ROUTER = re.compile(r"\b(\w+)\s*(?::[^=\n{]+)?(?:=|:)\s*(?:[\w.]*[rR]outer\w*\s*\(\s*)?(?=\{)")
_CHECKS = re.compile(r"UNAUTHORIZED|FORBIDDEN|\bsession\b|\.user\b|userId|(?i:auth(?!or(?!iz)))")
_NARROWER = re.compile(r"(?i)admin|role|permission|owner|member|org|team|workspace|tenant|project|scope|service|internal|api_?key")
_GRANTS = re.compile(r"(?i)\badmin|role|permission|isowner|ismember")


def trpc(project: Project, route: Callable) -> list:
    files = {r: t for r, t in project.files.items() if re.search(r"[pP]rocedure\b", t)}
    if not any("@trpc/server" in t for t in project.files.values()):
        return []
    built: dict[str, tuple[str, str]] = {}
    makers: set[str] = set()
    for rel, text in files.items():
        for name, code in _makers(text):
            makers.add(name)
            built.setdefault(name, (rel, code))
    if makers:  # a router that only uses those never says "procedure"
        used_there = re.compile(rf"\b(?:{'|'.join(map(re.escape, makers))})\s*\(")
        files |= {r: t for r, t in project.files.items() if used_there.search(t)}
    for rel, text in files.items():
        for m in _BUILDER.finditer(text):
            code = _chain(text, m.end())
            if not re.search(r"\.\s*(?:mutation|query|subscription)\s*\(", code):
                built.setdefault(m.group(1), (rel, code))

    def asks(name: str, depth: int = 0) -> str | None:
        """What a procedure checks before the ones built on it run. None when it isn't in the project."""
        if name not in built or depth > 5:
            return None
        rel, code = built[name]
        said = ""
        for part in re.findall(r"^\s*(?:\w+\.)*(\w*[pP]rocedure\w*)", code):
            said += (asks(part, depth + 1) or "") if part != name else ""
        used = ""
        for m in re.finditer(r"\.\s*use\s*(?=\()", code):
            for arg in arguments(code, m.end()):
                word = re.match(r"[\w.]+", arg)
                source = function(project.files[project.imports(rel).get(word.group().split(".")[0], rel)], word.group().split(".")[-1]) if word else None
                used += f" {arg} {source or ''}"
        optional = re.search(r"(?i)maybe|optional|public|open|anon", name)
        if not optional and (_CHECKS.search(used) or re.search(r"(?i)auth|protect|private|logged|user", name)):
            said += _ROLE if _NARROWER.search(name) or _GRANTS.search(used) else _LOGIN
        elif not optional and used and (_NARROWER.search(name) or _GRANTS.search(used)):
            said += _ROLE
        return said

    routes = []
    for rel, text in files.items():
        spans = [(m.end(), balanced(text, m.end()), m.group(1)) for m in _ROUTER.finditer(text)]
        imports: dict[str, str] | None = None
        starts = [(m, m.group(2).split(".")[-1], "", m.end()) for m in _PROCEDURE.finditer(text)]
        for m in _MADE.finditer(text) if makers else ():
            if m.group(2) in makers:
                end = balanced(text, m.end())
                starts.append((m, m.group(2), text[m.end():end], end))
        for m, base, given, start in starts:
            guards = asks(base)
            if guards is None:
                continue
            if _RIGHTS.search(given):  # protectedProcedure({ role: "admin" })
                guards += _ROLE
            chain = _chain(text, start)
            calls: dict[str, list[str]] = {}
            pos = 0
            while call := re.compile(r"\s*\.\s*(\w+)\s*(?=\()").match(chain, pos):
                calls.setdefault(call.group(1), []).extend(arguments(chain, call.end()))
                pos = balanced(chain, call.end())
            kind = next((k for k in ("mutation", "query") if calls.get(k)), None)
            if kind is None:
                continue
            imports = project.imports(rel) if imports is None else imports
            body = project.handler(rel, calls[kind][-1], imports)
            if body is None:
                continue
            source = body
            for name in set(re.findall(r"(?<![\w.])(\w+)\(", body)) & imports.keys():  # the function that does the work
                body += "\n" + (function(project.files[imports[name]], name) or "")
            for own in calls.get("use", []):
                guards += _ROLE if _CHECKS.search(own) else ""
            sent = " ".join(calls.get("input", []))
            by_id = bool(re.search(r"(?i)\b(?:id|\w+Id|uuid|slug)\b\s*[:,}]", sent) or re.search(r"\binput\.(?:id|\w+Id|uuid|slug)\b", body)
                         or (re.match(r"\s*z\.(?:string|number|coerce|uuid|cuid2?)\b", sent) and re.search(r"\binput\b(?!\s*[.:}])", body)))
            body = re.sub(r"\bctx\??\.(?:session\??\.|auth\??\.)?(?:user|userId|session)\b", "current_user", body)
            for word in re.findall(r"\{([^{}]*)\}\s*=\s*input\b", body):  # const { id, userId } = input
                for sent_name in re.findall(r"\w+", word):
                    body = re.sub(rf"\b{sent_name}\b(?!\s*:)", "sent", body)
            body = re.sub(r"\binput\??\.\w+", "sent", body)
            inside = [re.sub(r"(?<=\w)(?:Router|Routes?)$", "", s[2]) for s in spans if s[0] < m.start() < s[1]]
            name = re.sub(r"(?<=\w)(?:Route|Procedure)$", "", m.group(1))
            routes.append(_make(route, kind.upper(), ".".join([*(i for i in inside if i.lower() not in ("app", "_app")), name]), rel,
                                text.count("\n", 0, m.start()) + 1, guards, body, by_id))
            routes[-1].source = source
    return routes


def _makers(text: str) -> Iterator[tuple[str, str]]:
    """The functions in this file that make a procedure, and the procedure each one gives back."""
    for m in _MAKER.finditer(text):
        after = balanced(text, m.end())
        body = re.compile(r"\s*(?::[^=;{]+)?=>\s*" if m.group(1) else r"\s*(?::[^{;]+)?(?=\{)").match(text, after)
        if not body:
            continue
        at = body.end()
        starts = [at + r.end() for r in re.finditer(r"\breturn\s+", text[at:balanced(text, at)])] if text[at:at + 1] == "{" else [at]
        for start in starts:
            if re.compile(r"\(?\s*(?:\w+\.)*\w*[pP]rocedure\w*\b").match(text, start):
                code = _chain(text, start)
                if not re.search(r"\.\s*(?:mutation|query|subscription)\s*\(", code):
                    yield m.group(1) or m.group(2), code
                    break


def _chain(text: str, start: int) -> str:
    """A value and the calls chained onto it: ``t.procedure.use(a).input(b)``."""
    i = start
    while m := re.compile(r"\s*\.?\s*\w+(?:\s*<[^>()]*>)?|\s*(?=\()").match(text, i):
        if m.end() == i and text[i:i + 1] != "(":
            break
        if text[m.end():m.end() + 1] == "(":
            i = balanced(text, m.end())
        elif i == start or m.group().lstrip().startswith("."):
            i = m.end()
        else:
            break
    return text[start:i]
