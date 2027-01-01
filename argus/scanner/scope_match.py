"""Finds code that checks one organisation and then opens a record of another.

    await requirePermission(input.organizationId)          // yours, so this passes
    await db.invoice.delete({ where: { id: input.id } })   // but whose is this one?

The caller chooses both ids. When nothing ties them together, naming your own
organisation opens the door to everyone else's records. Anything that could be
such a tie counts as one, also when it can't be followed.

This is the JavaScript and TypeScript side; ``scope_match_py`` reads Python.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator

from argus.scanner.js_source import arguments, balanced

WIDE = r"(?:org(?:ani[sz]ation)?|team|workspace|tenant|company|business|agency)"
NARROW = r"(?:project|site|store|shop|group|space)"
_KEY = r"_?(?:id|slug|uuid|key)"
SCOPE = re.compile(rf"(?i)^(?:\w*_)?(?:\w*(?:current|active|target|parent))?(?:({WIDE})|{NARROW}){_KEY}$")
_SCOPE_WORD = re.compile(rf"(?i)(?<![a-z])(?:{WIDE}|{NARROW})s?(?:{_KEY})?(?![a-z])|(?:Org(?:ani[sz]ation)?|Team|Workspace|Tenant|Company|Project)(?:Id|Slug)")
_RECORD = re.compile(r"^(?:id|\w+Id|\w+_id|uuid|\w+U[uU]id)$")
PERSON = re.compile(r"(?i)^(?:user|owner|author|assignee|creator|actor|created_?by|customer|clerk|stripe|external)")
_WHO = re.compile(r"(?i)\b(?:ctx|context|session|auth|current_?user|user_?id|user|viewer|actor|me|req|request|principal)\b")

# Where what the caller sends comes from.
_SENT = r"(?:(?:await\s+)?(?:\w+\.)?(?:input|params|query|body|payload|args|parsedInput|validated\w*|parsed\w*)(?:\.data)?|\(\s*await\s+(?:\w+\.)?params\s*\))"
_SENT_NAME = re.compile(rf"(?<![\w.]){_SENT}\s*[?!]?\.\s*(\w+)\b(?!\s*\()")
_TAKEN = re.compile(rf"\{{([^{{}}]*)\}}\s*(?::[^=;()]+)?=\s*(?:{_SENT}\b(?!\s*[?!]?\.\s*\w)|await\s+\w+\.json\(|[\w.]+\.(?:safeP|p)arse(?:Async)?\()")

_CHECK = re.compile(r"^(?:require|assert|ensure|verify|check|enforce|authori[sz]e|can(?=[A-Z_])|has(?=[A-Z_])|is(?=[A-Z_])(?!Valid|NaN|Array|ObjectId|Null|Empty|U)|guard|protect|must)|"
                    r"(?i:permission|access|member|role|authz|belongs|owner|allowed)")
# Mentions both ids and compares nothing.
_NOTES = re.compile(r"(?i)^(?:create|insert|add|push|log|audit|record|track|emit|dispatch|notify|publish|revalidate|invalidate|send|enqueue|trigger|"
                    r"capture|info|warn|error|debug|json|build|render|format|serialize|new\w*|\w*(?:Error|Exception)$|set|values|return|if|for|while|switch|catch|\$?transaction)|log$|audit|activity|event|analytics|notif")
_BLOCK = re.compile(r"(?:return|if|for|while|switch|catch|\$?transaction)$")
_STORE = r"(?:(?i:\w*prisma\w*|\w*db|tx|trx|\w*drizzle|\w*repo(?:sitory)?|\w*model|em|\w*entityManager|manager|\w*supabase\w*|\w*client)\w*|[A-Z]\w+)"
_WRITE = r"(?:update|delete|destroy|remove|soft(?:Delete|Remove)|restore|archive|findByIdAnd\w+|findOneAnd\w+|replaceOne)\w*"
_READ = r"(?:find|get|select|query|fetch|load)\w*"
_OP = re.compile(rf"(?<![\w.])(?:this\.)?(?:ctx\.|context\.)?({_STORE})(?:\.query)?((?:\.\w+){{0,2}}?|\.from\([^()]*\))\s*\.\s*(?:({_WRITE})|({_READ}))\s*(?:<[^>()]*>)?(?=\()")
_CALL = re.compile(r"([\w$]+)\s*(?:<[^>()]*>)?(?=\()")
_MARK = re.compile(r"§(\w+)§")
# A function's name -> its source, and the same for the names used in there.
Find = Callable[[str], "tuple[str, Find] | None"]


def names_scope(code: str) -> bool:
    """Whether an organisation's id is named here at all."""
    return any(SCOPE.match(word) for word in set(re.findall(r"\w+", code)))


def _mark(code: str, names: Iterable[str]) -> str:
    """``code`` with every value the caller sent written as §name§."""
    code = _SENT_NAME.sub(r"§\1§", code)
    local: dict[str, str] = {n: n for n in names}
    for m in _TAKEN.finditer(code):
        for part in m.group(1).split(","):
            if word := re.match(r"\s*(\w+)\s*(?::\s*(\w+))?", part):
                local[word.group(2) or word.group(1)] = word.group(1)
    for alias, name in re.findall(r"\b(?:const|let)\s+(\w+)\s*(?::[^=;\n]+)?=\s*(?:(?:new\s+)?[\w.]*(?:String|Number|parseInt|parse|ObjectId)\s*)?\(?§(\w+)§\)?!?\s*(?:as\s+\w+\s*)?[;\n]", code):
        local[alias] = name
    return _rename(code, local)


def _rename(code: str, local: dict[str, str]) -> str:
    wanted = {a: n for a, n in local.items() if _RECORD.match(n) or SCOPE.match(n)}
    if wanted:
        code = re.sub(rf"(?<![\w.§'\"`])({'|'.join(map(re.escape, wanted))})\b(?![\w§'\"`]|\s*\??:)", lambda m: f"§{wanted[m.group(1)]}§", code)
        code = re.sub(rf"(:\s*)({'|'.join(map(re.escape, wanted))})\b(?=\s*[,}})])", lambda m: f"{m.group(1)}§{wanted[m.group(2)]}§", code)
    return code


def _follow(code: str, find: Find, depth: int = 0, seen: frozenset = frozenset()) -> str:
    """``code`` and the functions it hands the ids to, with the ids marked there too."""
    out, last, more = [], 0, []
    for m in re.finditer(r"(?<![\w.])((?:this\.)?(?:\w+\.)?\w+)\s*(?=\()", code):
        name = m.group(1)
        args = arguments(code, m.end()) if "§" in code[m.end():balanced(code, m.end())] else []
        if not args or _CHECK.search(name.split(".")[-1]) or name in seen or not (found := find(name)):
            continue
        source, inner = found
        opens = source.find("(")
        local: dict[str, str] = {}
        for param, arg in zip(arguments(source, opens), args, strict=False) if opens >= 0 else ():
            given = re.fullmatch(r"§(\w+)§", arg.strip())
            takes = re.match(r"\w+", param)
            fields = dict((k or v, v) for k, v in re.findall(r"(?:(\w+)\s*:\s*)?§(\w+)§", arg)) if arg.lstrip().startswith("{") else {}
            if given and takes:
                local[takes.group()] = given.group(1)
            elif fields and takes:  # remove({ id, organizationId }) into remove(input)
                source = re.sub(rf"(?<![\w.]){takes.group()}\s*[?!]?\.\s*({'|'.join(fields)})\b", lambda f, at=fields: f"§{at[f.group(1)]}§", source)
                local |= {v: fields[k] for v, k in _fields(source, takes.group()) if k in fields}
            elif fields:
                local |= {v: fields[k] for k, v in ((p.group(1), p.group(2) or p.group(1)) for p in re.finditer(r"(\w+)\s*(?::\s*(\w+))?", param)) if k in fields}
        if not local and "§" not in source:
            continue
        body = _rename(source, local)
        body = _follow(body, inner, depth + 1, seen | {name}) if depth < 2 else body
        if not _OP.search(body):
            continue  # what it does with the ids can't be seen from here
        more.append(body)
        out.append(code[last:m.start()] + "log")  # looked inside, so the call itself proves nothing
        last = m.end()
    return "".join(out) + code[last:] + "\n;" + "\n;".join(more)


def _fields(source: str, name: str) -> list[tuple[str, str]]:
    """(local name, field) for ``const { id, orgId: org } = name``."""
    return [(p.group(2) or p.group(1), p.group(1)) for m in re.finditer(rf"\{{([^{{}}]*)\}}\s*=\s*{name}\b(?!\s*[.(])", source)
            for p in re.finditer(r"(\w+)\s*(?::\s*(\w+))?", m.group(1))]


def _calls(code: str) -> Iterator[tuple[str, str]]:
    """Every call: its name and its arguments, without the functions passed along."""
    for m in _CALL.finditer(code):
        inside = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"", "''", code[m.end():balanced(code, m.end())])
        while arrow := re.search(r"=>\s*(?=\{)|\bfunction\b[^{]*(?=\{)", inside):
            inside = inside[:arrow.start()] + " " + inside[balanced(inside, arrow.end()):]
        yield m.group(1), inside


def _picks(code: str) -> Iterator[tuple[str, bool, str]]:
    """Every database call: what it's about, whether it changes data, and what it picks the record by."""
    # A client made for one organisation: const db = forTenant(organizationId)
    limited = set(re.findall(r"\b(?:const|let)\s+(\w+)\s*=\s*(?:await\s+)?[\w.$]+\([^()]*§\w+§", code))
    for m in _OP.finditer(code):
        if m.group(1) in limited or re.search(r"(?i)tenant|scoped|org|rls|team", m.group(1)):
            continue
        end = balanced(code, m.end())
        args = arguments(code, m.end())
        by, about = [], m.group(2)
        pos = end
        while call := re.compile(r"\s*[?!]?\.\s*(\w+)\s*(?:<[^>()]*>)?(?=\()").match(code, pos):
            pos = balanced(code, call.end())
            inside = code[call.end():pos]
            if re.match(r"(?i)where|andWhere|eq$|match$|filter|having|in$", call.group(1)):
                by.append(inside)
            elif call.group(1) == "from":
                about += inside
        if not by and args:
            by.append(_where(args[0]))
        elif args:
            about += args[0]
        yield about, bool(m.group(3)), " ".join(by)


def _where(arg: str) -> str:
    """What a query's first argument picks by: its ``where``, or all of it when it has none."""
    where = re.search(r"\bwhere\s*:\s*", arg) if arg.lstrip().startswith("{") else None
    if not where:
        return "" if re.search(r"\b(?:where|data)\b", arg) else arg
    rest = arg[where.end():]
    return rest[:balanced(rest, 0)] if rest.startswith("{") else arguments(f"({rest})", 0)[0]


def other_scope(code: str, names: Iterable[str] = (), checked: Iterable[str] = (), reads: bool = False,
                find: Find | None = None) -> tuple[str, str] | None:
    """(the organisation id that is checked, the id that picks a record nobody checked), or None.

    ``names`` are local names that hold what the caller sent, ``checked`` the ids a
    guard in front of this code looks at. With ``reads``, opening a record counts too.
    ``find`` looks up a function this code calls.
    """
    code = _mark(code, names)
    if not any(SCOPE.match(s) for s in (*_MARK.findall(code), *checked)):
        return None
    if find:
        code = _follow(code, find)
    sent = set(_MARK.findall(code))
    scopes = {s for s in sent | set(checked) if SCOPE.match(s)}
    if not scopes:
        return None
    calls = list(_calls(code))
    known = {s for s in scopes if s in checked or any(
        f"§{s}§" in inside and not _NOTES.search(name) and (_CHECK.search(name) or _WHO.search(re.sub(r"§\w+§", " ", inside)))
        for name, inside in calls)}
    if not known or any(f"§{s}§" in inside and re.match(r"(?i)(?:run)?(?:with|for|in|as)_?(?:org|tenant|team|workspace|rls)", name)
                        for s in known for name, inside in calls):
        return None
    said = code
    for m in reversed(list(_CALL.finditer(code))):  # a log line that mentions it compares nothing
        if _NOTES.search(m.group(1)) and not _BLOCK.match(m.group(1)):
            said = said[:m.end()] + "()" + said[balanced(said, m.end()):]
    # The record's own organisation is looked at: invoice.organizationId !== …, invoice.team.members
    for owner, word in re.findall(r"(?<!eq\()(?<![\w.§])(\w+(?:\[\d\])?)(?:[?!]?\.\w+)*?[?!]?\.(\w+)", said):
        if _SCOPE_WORD.fullmatch(word) and not re.match(r"(?i)ctx|context|session|auth|req|user|member|this|prisma|db|tx|schema|t$", owner) \
                and not re.search(rf"eq\(\s*{re.escape(owner)}\.{word}\b", code):
            return None
    if re.search(rf"\{{[^{{}}]*\b\w*(?i:(?:{WIDE}|{NARROW}){_KEY})\b[^{{}}]*\}}\s*=(?!\s*(?:{_SENT}|await\s+\w+\.json|[\w.]+\.(?:safeP|p)arse))", said):
        return None
    wide = {s for s in known if (m := SCOPE.match(s)) and m.group(1)}
    for about, writes, by in _picks(code):
        ids = set(_MARK.findall(by))
        if len(ids) != 1:
            continue
        record = ids.pop()
        held = [f"§{record}§", *_taken_from(code, record)]
        if not (writes or reads or _changed(code, held[1:])):
            continue
        scope = next(iter(sorted(wide or known)))
        if record in known or not _RECORD.match(record) or PERSON.match(record) or (SCOPE.match(record) and not (wide and not SCOPE.match(record).group(1))):
            continue
        plain = re.sub(rf"(?:\b\w+\s*:\s*)?§{record}§", " ", by)
        if _SCOPE_WORD.search(plain) or _WHO.search(plain) or re.search(r"\b\w+Id\s*:", plain) or re.search(rf"(?i){WIDE}s?$" if wide else rf"(?i)(?:{WIDE}|{NARROW})s?$", re.split(r"[.(,)]", about.strip(")"))[-1].strip()):
            continue
        if re.search(rf"[=!]==?\s*§{record}§|§{record}§\s*[=!]==?\s*(?!null|undefined|['\"])", code):
            continue  # found in a list that was looked up another way
        if any(not _NOTES.search(name) and _ties(name, inside, word) for word in held
               for name, inside in calls if re.search(rf"(?<![\w.]){word}(?!\w|\s*:)", inside)):
            continue
        return scope, record
    return None


def _taken_from(code: str, record: str) -> list[str]:
    """Names of what was looked up by this id: comparing those compares the record."""
    return re.findall(rf"\b(?:const|let)\s+(\w+)\s*(?::[^=;\n]+)?=\s*(?:await\s+)?(?:(?!\b(?:const|let)\b)[^;]){{0,400}}?§{record}§", code)


def _changed(code: str, held: list[str]) -> bool:
    """Whether a record that was looked up is changed afterwards: invoice.deleteOne(), where: { id: invoice.id }"""
    return any(re.search(rf"(?<![\w.]){word}\s*[?!]?\.\s*(?:save|remove|(?:delete|update)(?:One)?|destroy|set)\(", code) or any(
        writes and re.search(rf"(?<![\w.]){word}\s*[?!]?\.\s*_?id\b", by) for _, writes, by in _picks(code)) for word in held)


def _ties(name: str, inside: str, held: str) -> bool:
    """Whether a call could compare the record with who is asking or with an organisation."""
    if _CHECK.search(name) or name in ("includes", "has"):
        return True
    if re.fullmatch(rf"(?:{_WRITE}|{_READ}|upsert\w*|count|aggregate)", name) and (args := arguments(inside, 0)) \
            and (args[0].lstrip().startswith("{") or name.startswith("findById")):
        inside = _where(args[0])  # what is written or shown says nothing about whose it is
        if not re.search(rf"(?<![\w.]){held}(?!\w|\s*:)", inside):
            return False
    rest = re.sub(rf"(?<![\w.]){held}(?!\w)", " ", inside)
    return bool(any(_RECORD.match(n) or SCOPE.match(n) for n in _MARK.findall(rest)) or _WHO.search(rest) or _SCOPE_WORD.search(rest))
