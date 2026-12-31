"""Routes of Spring, Laravel and Rails apps, for ``api_routes`` to judge.

Each reader returns the routes it could follow to their code, with what runs
before them (annotations, middleware, before_action) and what they do. A route
whose code can't be found is left out rather than guessed at.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from argus.scanner.follow_input import _views

# How each language asks who is signed in, in one word the judge knows.
_WHO = re.compile(
    r"\bAuth::(?:user|id|guard)\(\s*[^()]*\)|\bauth\(\s*[^()]*\)(?:->\w+\(\))*|\$?(?:this->)?request(?:\(\))?->user\(\)|"
    r"SecurityContextHolder(?:\s*\.\s*\w+\(\))*|\bCurrent\.(?:user|account)|\bSecurityUtils?\s*\.\s*\w+\(\)|\bStpUtil\.\w+\(\)")


def _plain(code: str) -> str:
    return _WHO.sub("current_user", code).replace("->", ".").replace("::", ".").replace("$", "")


def _block(text: str, start: int, pair: str = "{}") -> int:
    """Where the bracket opened at ``start`` closes. Strings must be blanked."""
    depth = 0
    for i in range(start, len(text)):
        depth += (text[i] == pair[0]) - (text[i] == pair[1])
        if not depth:
            return i
    return len(text)


# --------------------------------------------------------------------------- #
# Spring
# --------------------------------------------------------------------------- #
_MAPPING = re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\b")
_SPRING_WHOLE = re.compile(
    r"(?:SecurityFilterChain|SecurityWebFilterChain|WebSecurityConfigurerAdapter|HttpSecurity)\b[\s\S]*\bauthenticated\(\)"
    r"|(?:HandlerInterceptor|OncePerRequestFilter|WebFilter|ShiroFilterFactoryBean|implements\s+Filter)\b[\s\S]*"
    r"(?i:token|login|session|principal|authc|unauthori[sz]ed)")


def spring(files: dict[str, str], route: Callable) -> tuple[list, bool]:
    routes, whole = [], False
    for rel, text in files.items():
        whole |= bool(_SPRING_WHOLE.search(text))
        head = re.search(r"@(?:Rest)?Controller\b", text)
        if not head:
            continue
        raw, code = _views(text, "Java")
        cls = re.search(r"\bclass\s+\w+[^{]*\{", code[head.start():])
        if not cls:
            continue
        opens = head.start() + cls.start()
        above = raw[code.rfind(";", 0, head.start()) + 1:opens]
        base = _path(above) if _MAPPING.search(above) else ""
        for m in _MAPPING.finditer(code, opens):
            at = m.end()
            said = ""
            if code[at:at + 1] == "(":
                end = _block(code, at, "()")
                said, at = raw[at:end + 1], end + 1
            sign = re.compile(r"\s*((?:@\w+(?:\s*\((?:[^()]|\([^()]*\))*\))?\s*)*)([\w<>\[\],.?\s]+?)\s(\w+)\s*\(").match(code, at)
            if not sign:
                continue
            closes = _block(code, sign.end() - 1, "()")
            body_at = code.find("{", closes)
            if body_at < 0 or ";" in code[closes:body_at]:
                continue
            verb = m.group(1).upper()
            if verb == "REQUEST":
                verb = next((v for v in ("DELETE", "PUT", "PATCH", "POST") if f"RequestMethod.{v}" in said or f"method = {v}" in said), "GET")
            # Annotations may also stand above the mapping.
            before = code[max(code.rfind("}", 0, m.start()), code.rfind(";", 0, m.start()), code.rfind("{", 0, m.start())) + 1:m.start()]
            params = code[sign.end():closes]
            body = _plain(raw[body_at:_block(code, body_at) + 1])
            who = re.search(r"(?:@AuthenticationPrincipal[^,]*|\b(?:Principal|Authentication|\w*UserDetails)\s+|@(?:Current|Login)\w*[^,]*)\b(\w+)\s*(?:,|$)", params)
            if who:
                body = re.sub(rf"\b{who.group(1)}\b", "current_user", body)
            routes.append(route(verb, _join(base, _path(said)), rel, code.count("\n", 0, sign.start(3)) + 1,
                                f"{above} {before} {sign.group(1)} {params}", body))
    return routes, whole


def _path(said: str) -> str:
    m = re.search(r"\"(/?[^\"]*)\"", said[said.find("Mapping") + 1:])
    return m.group(1) if m else ""


def _join(a: str, b: str) -> str:
    return re.sub(r"/{2,}", "/", f"/{a}/{b}").rstrip("/") or "/"


# --------------------------------------------------------------------------- #
# Laravel
# --------------------------------------------------------------------------- #
_LARAVEL_ROUTE = re.compile(r"(?:Route::|->)(get|post|put|patch|delete|any|match|resource|apiResource)\s*\(")
_RESOURCE = {"index": ("GET", ""), "store": ("POST", ""), "show": ("GET", "/{id}"), "update": ("PUT", "/{id}"),
             "destroy": ("DELETE", "/{id}")}


def _php_functions(text: str) -> dict[str, tuple[int, str, str]]:
    """name -> (line, parameters, body)"""
    raw, code = _views(text, "PHP")
    out = {}
    for m in re.finditer(r"\bfunction\s+(\w+)\s*\(", code):
        closes = _block(code, m.end() - 1, "()")
        body_at = code.find("{", closes)
        if body_at >= 0 and ";" not in code[closes:body_at]:
            out[m.group(1)] = (code.count("\n", 0, m.start()) + 1, raw[m.end():closes], raw[body_at:_block(code, body_at) + 1])
    return out


def laravel(files: dict[str, str], route: Callable) -> tuple[list, bool]:
    if not any("Illuminate\\" in t for t in files.values()):
        return [], False
    classes: dict[str, str] = {}
    for rel, text in files.items():
        if m := re.search(r"(?m)^(?:abstract\s+|final\s+|readonly\s+)*class\s+(\w+)", text):
            classes.setdefault(m.group(1), rel)
    known: dict[str, dict] = {}

    def functions(name: str) -> dict:
        if name not in known:
            known[name] = _php_functions(files[classes[name]]) if name in classes else {}
        return known[name]

    base = functions("Controller").get("__construct", (0, "", ""))[2]
    whole = "middleware" in base and "auth" in base
    routes = []

    def add(verb: str, path: str, guards: str, cls: str, method: str) -> None:
        found = functions(cls).get(method)
        if not found:
            return
        line, params, body = found
        guards += " " + functions(cls).get("__construct", (0, "", ""))[2] + " " + params
        text = files[classes[cls]]
        guards += " ".join(re.findall(r"#\[(?:Middleware|Authorize)[^\n]*", text))
        if re.search(r"function\s+middleware\s*\(", text):
            guards += functions(cls).get("middleware", (0, "", ""))[2]
        for form in re.findall(r"\b(\w+Request)\s+\$", params):  # a form request can refuse by itself
            allowed = functions(form).get("authorize", (0, "", ""))[2]
            if not re.search(r"return\s+true\s*;", allowed):
                guards += " " + _plain(allowed)
                body += " " + allowed
        routes.append(route(verb, _join("", path), classes[cls], line, _plain(guards), _plain(body)))

    for rel, text in files.items():
        if not re.search(r"(?:^|/)routes/[\w./-]+\.php$", rel) or "Route::" not in text:
            continue
        raw, code = _views(text, "PHP")
        groups = []
        for m in re.finditer(r"\bgroup\s*\(", code):
            begins = max(code.rfind(";", 0, m.start()), code.rfind("{", 0, m.start()), code.rfind("}", 0, m.start())) + 1
            ends = _block(code, m.end() - 1, "()")
            inner = code.find("{", m.end(), ends)
            groups.append((m.start(), ends, raw[begins:inner if inner > 0 else ends]))
        for m in _LARAVEL_ROUTE.finditer(code):
            begins = max(code.rfind(";", 0, m.start()), code.rfind("{", 0, m.start()), code.rfind("}", 0, m.start())) + 1
            closes = _block(code, m.end() - 1, "()")
            stop = code.find(";", closes)
            args = raw[m.end():closes]
            path = re.match(r"\s*(?:\[[^\]]*\]\s*,\s*)?['\"]([^'\"]*)['\"]", args)
            if not path or "Route::" not in raw[begins:m.start() + 7]:
                continue
            guards = " ".join([raw[begins:m.start()], raw[closes:stop], *(g[2] for g in groups if g[0] < m.start() < g[1])])
            prefix = "".join(f"/{p}" for g in groups if g[0] < m.start() < g[1] for p in re.findall(r"prefix['\"]?\s*(?:\(|=>)\s*['\"]([^'\"]*)", g[2]))
            verb, full = m.group(1), f"{prefix}/{path.group(1)}"
            target = re.search(r"(\w+)::class(?:\s*,\s*['\"](\w+)['\"])?|['\"](?:[\w\\]*\\)?(\w+)@(\w+)['\"]", args)
            if not target:
                if "function" in args and "{" in args and verb not in ("resource", "apiResource"):
                    routes.append(route(verb.upper(), _join("", full), rel, code.count("\n", 0, m.start()) + 1, _plain(guards),
                                        _plain(args[args.index("{"):])))
                continue
            cls, method = target.group(1) or target.group(3), target.group(2) or target.group(4) or "__invoke"
            if verb in ("resource", "apiResource"):
                for name, (v, tail) in _RESOURCE.items():
                    add(v, full + tail, guards, cls, name)
            else:
                add("POST" if verb in ("any", "match") else verb.upper(), full, guards, cls, method)
    return routes, whole


# --------------------------------------------------------------------------- #
# Rails
# --------------------------------------------------------------------------- #
_RAILS_ACTIONS = {"create": ("POST", ""), "update": ("PATCH", "/:id"), "destroy": ("DELETE", "/:id"), "show": ("GET", "/:id"),
                  "edit": ("GET", "/:id/edit")}
_FILTER = re.compile(r"(?m)^[ \t]*(skip_)?(?:before_action|before_filter|prepend_before_action|around_action)\b\s*\(?(.*(?:,\s*\n.*)*)")


def _ruby_methods(raw: str, code: str) -> dict[str, tuple[int, str, bool]]:
    """name -> (line, body, public)"""
    out = {}
    hidden = re.search(r"(?m)^[ \t]*(?:private|protected)[ \t]*$", code)
    for m in re.finditer(r"(?m)^([ \t]*)(private\s+|protected\s+)?def\s+(\w+[?!]?)", code):
        end = re.compile(rf"(?m)^{m.group(1)}end\b").search(code, m.end())
        out[m.group(3)] = (code.count("\n", 0, m.start()) + 1, raw[m.start():end.start() if end else m.end()],
                           not m.group(2) and not (hidden and m.start() > hidden.start()))
    return out


def rails(files: dict[str, str], route: Callable) -> tuple[list, bool]:
    controllers = {r: t for r, t in files.items() if re.search(r"(?:^|/)app/controllers/", r)}
    if not controllers:
        return [], False
    known: dict[str, dict] = {}
    for rel, text in controllers.items():
        raw, code = _views(text, "Ruby")
        m = re.search(r"(?m)^\s*(class|module)\s+([\w:]+)(?:\s*<\s*([\w:]+))?", code)
        names = re.findall(r"(?m)^\s*(?:class|module)\s+([\w:]+)", code)
        if not m or not names:
            continue
        cls = re.search(r"(?m)^\s*class\s+([\w:]+)(?:\s*<\s*([\w:]+))?", code)
        name = (cls.group(1) if cls else names[-1]).split("::")[-1]
        info = {"rel": rel, "parent": (cls.group(2) or "").split("::")[-1] if cls else "", "raw": raw, "methods": _ruby_methods(raw, code),
                "filters": [(bool(f.group(1)), f.group(2)) for f in _FILTER.finditer(raw)],
                "includes": re.findall(r"(?m)^\s*include\s+([\w:]+)", code),
                "macros": " ".join(re.findall(r"(?m)^\s*(?:load_and_authorize_resource|authorize_resource|http_basic_\w+|authenticate\w*)\b.*", raw))}
        key = "/".join([*rel.split("app/controllers/", 1)[1].split("/")[:-1], name])
        known[key] = info
        known.setdefault(name, info)
    verbs = "\n".join(t for r, t in files.items() if re.search(r"(?:^|/)config/routes(?:/|\.rb$)", r))

    def chain(info: dict, seen: tuple = ()) -> list[dict] | None:
        """The controller, what it includes and what it is built on; None when that isn't in the project."""
        out = [info]
        for inc in info["includes"]:
            other = known.get(inc.split("::")[-1])
            if other and other not in seen:
                out.append(other)
            elif not other and re.search(r"(?i)auth|session|login", inc):
                out.append({**info, "filters": [(False, f":authenticate_with_{inc}")], "methods": {}, "macros": "", "includes": []})
        parent = info["parent"]
        if parent in ("Base", "API", ""):
            return out
        above = known.get(parent)
        if above is None or above in seen or above is info:
            return None
        rest = chain(above, (*seen, info))
        return None if rest is None else out + rest

    routes = []
    for key, info in known.items():
        if "/" not in key and any(k != key and v is info for k, v in known.items()):
            continue
        if not info["rel"].endswith("_controller.rb"):
            continue
        family = chain(info)
        if family is None:
            continue
        methods: dict[str, tuple[int, str, bool]] = {}
        for part in reversed(family):
            methods.update(part["methods"])
        for action, (line, body, public) in info["methods"].items():
            if not public:
                continue
            place = "/" + re.sub(r"_controller\.rb$", "", info["rel"].split("app/controllers/", 1)[1])
            if action in _RAILS_ACTIONS:
                verb, tail = _RAILS_ACTIONS[action]
            else:
                m = re.search(rf"\b(post|put|patch|delete)\b\s*\(?\s*(?::{action}\b|['\"][^'\"\n]*{action}['\"]|.*#{action}['\"])", verbs)
                verb, tail = (m.group(1).upper(), f"/:id/{action}") if m else ("GET", f"/{action}")
            guards, extra = [], ""
            filters = [f for part in reversed(family) for f in part["filters"]]
            skipped = {n for skip, said in filters if skip and _applies(said, action) for n in re.findall(r":(\w+[?!]?)", said.split("only")[0].split("except")[0])}
            for skip, said in filters:
                if skip or not _applies(said, action):
                    continue
                own = re.split(r",\s*(?:only|except|if|unless)\b", said)[0]
                for name in re.findall(r":(\w+[?!]?)", own):
                    if name in skipped:
                        continue
                    code = methods.get(name, (0, "", False))[1]
                    if re.search(r"@\w+\s*(?:\|\|)?=", code):  # it fetches the record, so it's part of the work
                        extra += "\n" + code
                    guards.append(f"{name} {code}")
                if "{" in own or " do" in own:
                    guards.append(own)
            guards += [part["macros"] for part in family]
            # Small helpers the action calls itself, like set_post or post_params.
            for name in set(re.findall(r"(?<![\w.:@])([a-z_]\w*[?!]?)", body)) & set(info["methods"]) - {action}:
                if not info["methods"][name][2]:
                    extra += "\n" + info["methods"][name][1]
            routes.append(route(verb, place + tail, info["rel"], line, "\n".join(guards), _plain(body + extra)))
    return routes, False


def _applies(said: str, action: str) -> bool:
    only = re.search(r"\bonly:\s*(\[[^\]]*\]|%i\[[^\]]*\]|:\w+)", said)
    if only:
        return bool(re.search(rf"\b{re.escape(action)}(?![\w?!])", only.group(1)))
    but = re.search(r"\bexcept:\s*(\[[^\]]*\]|%i\[[^\]]*\]|:\w+)", said)
    return not (but and re.search(rf"\b{re.escape(action)}(?![\w?!])", but.group(1)))
