"""Who may read and change the data: Supabase and Firebase access rules.

Apps built on Supabase or Firebase talk to the database straight from the
browser, with a key anyone can copy out of the page. The access rules are the
only thing between a visitor and everyone's data, so this reads them:

- Supabase: replays the project's SQL migrations in order and looks at where
  each table *ends up*: row security off, policies that let everyone write or
  read personal data, policies that trust fields users can edit themselves,
  views that skip row security, and definer functions with an open search path.
- Firebase: Firestore and Storage ``.rules`` files and Realtime Database JSON
  rules that are open to everyone or to anyone who signs in.
- The Supabase service key exposed to the browser through a public variable.

It only reads files. It never connects to a database or uses a key it finds.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from argus.config.defaults import IGNORE_DIRS
from argus.models import Finding, Severity

MAX_FILE_BYTES = 2_000_000

# Column or collection names that hold things about people or money. Public
# reading is often intended (a blog, a shop), so an open *read* is only worth
# reporting when the data looks like this.
_PERSONAL = re.compile(
    r"(?i)(?:^|_)(?:e?mail|phone|mobile|address|birth(?:day|date)?|dob|ssn|passport|password|passwd|"
    r"pin|token|secret|api_?key|salary|iban|card|cvv|medical|diagnosis|ip_?address|stripe_customer_id)(?:$|_)"
)
# email_domain or email_sent_at say something about an address without being one.
_ABOUT = re.compile(r"(?i)_(?:domain|verified|confirmed|enabled|count|limit|status|type|template|subject|attempts|"
                    r"error|sent|at|used|usage|url|provider)$")
_PERSONAL_COLLECTION = re.compile(
    r"(?i)^(?:users?|accounts?|customers?|patients?|members?|employees?|orders?|payments?|invoices?|"
    r"messages?|chats?|conversations?|private\w*|secrets?|tokens?|sessions?|subscriptions?)$"
)
_OWNER_COLUMNS = ("user_id", "owner_id", "author_id", "created_by", "profile_id", "account_id", "owner", "uid")


# --------------------------------------------------------------------------- #
# SQL: split a file into statements without tripping over quotes and comments
# --------------------------------------------------------------------------- #
_SQL_SKIP = re.compile(
    r"--[^\n]*|/\*.*?\*/|'(?:[^']|'')*'|\"(?:[^\"]|\"\")*\"|(\$[A-Za-z_]*\$).*?\1", re.S)


def _blank(text: str) -> str:
    """Same length, newlines kept, so line numbers stay right."""
    return re.sub(r"[^\n]", " ", text)


def _statements(sql: str, line: int = 1) -> Iterator[tuple[str, int]]:
    """Each statement with comments blanked, and the line it starts on."""
    clean, ends, pos = [], [], 0
    for m in _SQL_SKIP.finditer(sql):
        gap = sql[pos:m.start()]
        ends += [pos + i for i, c in enumerate(gap) if c == ";"]
        clean += [gap, _blank(m.group()) if m.group().startswith(("--", "/*")) else m.group()]
        pos = m.end()
    gap = sql[pos:]
    ends += [pos + i for i, c in enumerate(gap) if c == ";"]
    text = "".join([*clean, gap])
    start = 0
    for end in [*ends, len(text)]:
        raw = text[start:end]
        body = raw.strip()
        if body:
            yield body, line + text.count("\n", 0, start + len(raw) - len(raw.lstrip()))
        start = end + 1


_NAME = r'(?:"[^"]+"|[A-Za-z_][\w$]*)(?:\s*\.\s*(?:"[^"]+"|[A-Za-z_][\w$]*))?'
_CREATE_TABLE = re.compile(rf"(?is)^create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?({_NAME})\s*(.*)$")
_DROP = re.compile(r"(?is)^drop\s+(table|view)\s+(?:if\s+exists\s+)?(.+?)(?:\s+(?:cascade|restrict))?$")
_ALTER_TABLE = re.compile(rf"(?is)^alter\s+(?:table|view)\s+(?:if\s+exists\s+)?(?:only\s+)?({_NAME})\s+(.*)$")
_CREATE_POLICY = re.compile(rf'(?is)^create\s+policy\s+("[^"]+"|\S+)\s+on\s+({_NAME})(.*)$')
_ALTER_POLICY = re.compile(rf'(?is)^alter\s+policy\s+("[^"]+"|\S+)\s+on\s+({_NAME})(.*)$')
_DROP_POLICY = re.compile(rf'(?is)^drop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\S+)\s+on\s+({_NAME})')
_GRANT = re.compile(r"(?is)^(grant|revoke)\s+(.+?)\s+on\s+(.+?)\s+(?:to|from)\s+(.+)$")
_DEFAULTS_OFF = re.compile(r"(?is)^alter\s+default\s+privileges\b.*\brevoke\b.*\bon\s+tables\s+from\b.*\banon\b")
_VIEW = re.compile(rf"(?is)^create\s+(?:or\s+replace\s+)?view\s+({_NAME})(.*?)\bas\b(.*)$")
_FUNCTION = re.compile(rf"(?is)^create\s+(?:or\s+replace\s+)?function\s+({_NAME})\s*\(")
_DYNAMIC_RLS = re.compile(r"(?is)enable\s+row\s+level\s+security")
_KEYWORD = re.compile(r"(?i)\b(?:create|alter|drop|grant|revoke)\b")


@dataclass
class _Policy:
    name: str
    command: str        # all | select | insert | update | delete
    roles: set[str]
    using: str | None
    check: str | None
    restrictive: bool
    file: str
    line: int


@dataclass
class _Table:
    name: str           # schema.table
    file: str
    line: int
    columns: list[str] = field(default_factory=list)
    rls: bool = False
    policies: dict[str, _Policy] = field(default_factory=dict)
    switched_off: bool = False
    # Roles whose access was changed by hand; None means the platform default.
    granted: set[str] | None = None


@dataclass
class _Database:
    schemas: set[str] = field(default_factory=lambda: {"public"})
    tables: dict[str, _Table] = field(default_factory=dict)
    views: dict[str, tuple[str, int, bool, str]] = field(default_factory=dict)
    functions: dict[str, tuple[str, int]] = field(default_factory=dict)
    dynamic_rls: bool = False
    default_access: bool = True


def _ident(raw: str) -> str:
    parts = [p.strip().strip('"') if p.strip().startswith('"') else p.strip().lower()
             for p in re.findall(r'"[^"]+"|[^.\s]+', raw)]
    return ".".join(parts if len(parts) > 1 else ["public", *parts])


def _clause(text: str, keyword: str) -> str | None:
    """The bracketed expression after USING / WITH CHECK, brackets balanced."""
    m = re.search(rf"(?i)\b{keyword}\s*\(", text)
    if not m:
        return None
    depth, i, quoted = 1, m.end(), False
    while i < len(text) and depth:
        c = text[i]
        if c == "'":
            quoted = not quoted
        elif not quoted:
            depth += (c == "(") - (c == ")")
        i += 1
    return text[m.end():i - 1].strip()


def _roles(text: str) -> set[str] | None:
    m = re.search(r"(?is)\bto\s+([\w\",\s]+?)(?=\s+(?:using|with)\b|$)", text)
    return {r.strip().strip('"').lower() for r in m.group(1).split(",") if r.strip()} if m else None


def _split_columns(body: str) -> list[str]:
    body = body.strip()
    if not body.startswith("("):
        return []
    depth, part, parts = 0, "", []
    for c in body:
        if c == "(":
            depth += 1
            if depth == 1:
                continue
        elif c == ")":
            depth -= 1
            if not depth:
                break
        elif c == "," and depth == 1:
            parts.append(part)
            part = ""
            continue
        part += c
    names = [re.match(r'\s*("[^"]+"|\w+)', p) for p in [*parts, part]]
    skip = {"constraint", "primary", "foreign", "unique", "check", "exclude", "like"}
    return [n for m in names if m and (n := m.group(1).strip('"').lower()) not in skip]


def _apply(db: _Database, stmt: str, rel: str, line: int) -> None:
    """Replay one statement."""
    low = stmt[:12].lower()
    if low.startswith("do") and re.match(r"(?i)do\b", stmt):
        body = re.search(r"(?s)(\$\w*\$)(.*)\1", stmt)
        if not body:
            return
        if re.search(r"(?i)\bexecute\b", body.group(2)) and _DYNAMIC_RLS.search(body.group(2)):
            db.dynamic_rls = True
        for inner, at in _statements(body.group(2), line + stmt.count("\n", 0, body.start(2))):
            # Skip past "begin", "if … then" and the like to the real command.
            m = _KEYWORD.search(inner)
            if m and not re.search(r"(?i)\bexecute\b", inner[:m.start()]):
                _apply(db, inner[m.start():], rel, at + inner.count("\n", 0, m.start()))
        return

    if m := _CREATE_TABLE.match(stmt):
        name = _ident(m.group(1))
        # "if not exists" and declarative schema files repeat tables: the first
        # one counts, and a repeat never switches row security back off.
        db.tables.setdefault(name, _Table(name, rel, line, _split_columns(m.group(2))))
    elif m := _ALTER_TABLE.match(stmt):
        _alter_table(db, _ident(m.group(1)), m.group(2), rel, line)
    elif m := _CREATE_POLICY.match(stmt):
        table = db.tables.get(_ident(m.group(2)))
        if table is None:
            # storage.objects and tables made in the dashboard: still worth
            # reading the policy, but row security there is unknown, so on.
            name = _ident(m.group(2))
            table = db.tables[name] = _Table(name, rel, line, rls=True)
        rest = m.group(3)
        command = re.search(r"(?i)\bfor\s+(all|select|insert|update|delete)\b", rest)
        name = m.group(1).strip('"')
        table.policies[name] = _Policy(
            name, command.group(1).lower() if command else "all", _roles(rest) or {"public"},
            _clause(rest, "using"), _clause(rest, r"with\s+check"),
            bool(re.search(r"(?i)\bas\s+restrictive\b", rest)), rel, line)
    elif m := _ALTER_POLICY.match(stmt):
        table = db.tables.get(_ident(m.group(2)))
        policy = table.policies.get(m.group(1).strip('"')) if table else None
        if table and policy:
            if rename := re.match(r'(?is)\s*rename\s+to\s+("[^"]+"|\S+)', m.group(3)):
                policy.name = rename.group(1).strip('"')
                table.policies[policy.name] = table.policies.pop(m.group(1).strip('"'))
                return
            policy.roles = _roles(m.group(3)) or policy.roles
            policy.using = _clause(m.group(3), "using") or policy.using
            policy.check = _clause(m.group(3), r"with\s+check") or policy.check
            policy.file, policy.line = rel, line
    elif m := _DROP_POLICY.match(stmt):
        if table := db.tables.get(_ident(m.group(2))):
            table.policies.pop(m.group(1).strip('"'), None)
    elif m := _DROP.match(stmt):
        for name in m.group(2).split(","):
            (db.tables if m.group(1).lower() == "table" else db.views).pop(_ident(name), None)
    elif _DEFAULTS_OFF.match(stmt):
        db.default_access = False
    elif m := _GRANT.match(stmt):
        _grant(db, *m.groups())
    elif m := _VIEW.match(stmt):
        safe = bool(re.search(r"(?i)security_invoker\s*(?:=\s*(?:true|on|1))?\s*[,)]", m.group(2)))
        db.views[_ident(m.group(1))] = (rel, line, safe, m.group(3))
    elif m := _FUNCTION.match(stmt):
        outside = re.sub(r"(?s)(\$\w*\$).*?\1", " ", stmt)
        name = _ident(m.group(1))
        if re.search(r"(?i)\bsecurity\s+definer\b", outside) and not re.search(r"(?i)\bset\s+search_path\b", outside):
            db.functions[name] = (rel, line)
        else:
            db.functions.pop(name, None)


def _alter_table(db: _Database, name: str, action: str, rel: str, line: int) -> None:
    table = db.tables.get(name)
    if view := db.views.get(name):
        if re.search(r"(?i)security_invoker", action):
            db.views[name] = (view[0], view[1], True, view[3])
    if table is None:
        return
    if re.search(r"(?i)\benable\s+row\s+level\s+security\b", action):
        table.rls = True
    elif re.search(r"(?i)\bdisable\s+row\s+level\s+security\b", action):
        # Point at the line that turned it off, not at the table.
        table.rls, table.switched_off, table.file, table.line = False, True, rel, line
    elif m := re.match(r'(?i)rename\s+to\s+("[^"]+"|\w+)', action):
        table.name = f"{name.split('.')[0]}.{_ident(m.group(1)).split('.')[-1]}"
        db.tables[table.name] = db.tables.pop(name)
    elif m := re.match(r'(?i)set\s+schema\s+("[^"]+"|\w+)', action):
        table.name = f"{m.group(1).strip(chr(34)).lower()}.{name.split('.')[-1]}"
        db.tables[table.name] = db.tables.pop(name)
    for m in re.finditer(r'(?i)\badd\s+column\s+(?:if\s+not\s+exists\s+)?("[^"]+"|\w+)', action):
        table.columns.append(m.group(1).strip('"').lower())


def _grant(db: _Database, verb: str, what: str, target: str, who: str) -> None:
    roles = {r.strip().strip('"').lower() for r in re.split(r"[,\s]+", who)} & {"anon", "authenticated", "public"}
    if not roles or not re.search(r"(?i)\b(?:all|select|insert|update|delete)\b", what):
        return
    if re.match(r"(?i)(?:function|routine|procedure|sequence|schema|all\s+(?:functions|sequences|routines))\b", target):
        return
    if m := re.match(r"(?i)all\s+tables\s+in\s+schema\s+(.+)$", target):
        schemas = {s.strip().strip('"').lower() for s in m.group(1).split(",")}
        tables = [t for t in db.tables.values() if t.name.split(".")[0] in schemas]
    else:
        names = re.sub(r"(?i)^table\s+", "", target).split(",")
        tables = [t for n in names if (t := db.tables.get(_ident(n)))]
    for t in tables:
        now = t.granted if t.granted is not None else ({"anon", "authenticated"} if db.default_access else set())
        # Taking away only some rights still leaves the table reachable.
        if verb.lower() == "grant":
            t.granted = now | roles
        elif re.search(r"(?i)\ball\b", what):
            t.granted = now - roles
        else:
            t.granted = now


# --------------------------------------------------------------------------- #
# Supabase: what the final state lets people do
# --------------------------------------------------------------------------- #
def _plain(expr: str | None) -> str:
    """Lower case, no spaces, and without the brackets around the whole thing."""
    text = re.sub(r"\s+", "", expr or "").lower()
    text = re.sub(r"\(selectauth\.(uid|role|jwt)\(\)(?:as\w+)?\)", r"auth.\1()", text)
    while text.startswith("(") and text.endswith(")"):
        depth = 0
        for i, c in enumerate(text):
            depth += (c == "(") - (c == ")")
            if not depth and i < len(text) - 1:
                return text
        text = text[1:-1]
    return text


_SIGNED_IN = re.compile(
    r"^(?:auth\.role\(\)(?:=|in\(?)'authenticated'(?:::text)?\)?|auth\.uid\(\)isnotnull|"
    r"auth\.uid\(\)=auth\.uid\(\)|auth\.jwt\(\)isnotnull)$")
_EDITABLE = re.compile(r"(?i)user_metadata|raw_user_meta_data")


def _audience(policy: _Policy, expr: str | None, storage: bool) -> str | None:
    """"anyone", "signed-in" (any account), or None when the rule narrows it down."""
    if not policy.roles & {"public", "anon", "authenticated"}:
        return None
    text = _plain(expr)
    if storage:
        # Naming the bucket says which files, not which people.
        text = re.sub(r"bucket_id=(?:any\([^)]*\)|'[^']*'(?:::text)?)(?:and)?", "", text)
        text = re.sub(r"and$", "", text) or "true"
    if text in ("true", "1=1", "'1'='1'"):
        return "anyone" if policy.roles & {"public", "anon"} else "signed-in"
    if _SIGNED_IN.match(text):
        return "signed-in"
    return None


_DOES = {"insert": "add rows to", "update": "change any row in", "delete": "delete any row from",
         "all": "read, change and delete everything in", "select": "read every row of"}


def _owner(table: _Table) -> str | None:
    return next((c for c in _OWNER_COLUMNS if c in table.columns), None)


def _quoted(name: str) -> str:
    return ".".join(p if re.fullmatch(r"[a-z_][a-z0-9_]*", p) else f'"{p}"' for p in name.split("."))


def _owner_policies(table: _Table) -> str:
    owner, name = _owner(table), _quoted(table.name)
    if not owner:
        return ("-- Then add a policy for each thing people should be able to do. With none, only\n"
                "-- your server can reach the table, which is the safe default.")
    return (f'create policy "Owners only" on {name}\n'
            f"  for all to authenticated\n  using ((select auth.uid()) = {owner})\n"
            f"  with check ((select auth.uid()) = {owner});")


def _reachable(db: _Database, table: _Table) -> bool:
    if table.name.split(".")[0] not in db.schemas:
        return False
    return bool(table.granted) if table.granted is not None else db.default_access


def _supabase_findings(db: _Database) -> list[Finding]:
    found: list[Finding] = []
    for table in db.tables.values():
        short = table.name.removeprefix("public.")
        storage = table.name == "storage.objects"
        personal = [c for c in table.columns if _PERSONAL.search(c) and not _ABOUT.search(c)]
        if not table.rls and _reachable(db, table):
            unsure = db.dynamic_rls
            ignored = (f" It has {len(table.policies)} access polic{'y' if len(table.policies) == 1 else 'ies'}, "
                       "but they do nothing while row security is off.") if table.policies else ""
            found.append(Finding(
                title=f"Anyone can read and change the {short} table",
                severity=Severity.MEDIUM if unsure else Severity.CRITICAL if personal else Severity.HIGH,
                category="access-control", detector="data-rules:supabase-rls-off",
                file=table.file, line=table.line, evidence=f"alter table {table.name} disable row level security" if table.switched_off else
                         f"create table {table.name}: row level security is never enabled",
                description="Row level security is off for this table. The key in your web page lets any visitor "
                            "call Supabase directly, so they can read, change and delete every row."
                            + (f" It holds {', '.join(personal[:4])}." if personal else "") + ignored
                            + (" One of your migrations turns row security on from a script, so check in the "
                               "Supabase dashboard whether it covered this table." if unsure else
                               " If your project was set not to expose new tables, this table isn't reachable yet, "
                               "but turn row security on before you grant access."),
                fix=f"alter table {_quoted(table.name)} enable row level security;\n"
                    + ("" if table.policies else _owner_policies(table)),
                cwe="CWE-862", confidence="low" if unsure else "high",
                metadata={"table": table.name},
            ))
            continue
        for p in table.policies.values():
            if not p.restrictive:
                found.extend(_policy_findings(table, p, storage, personal))
    for name, (file, line, safe, body) in db.views.items():
        reads = {_ident(t) for t in re.findall(rf"(?i)\b(?:from|join)\s+({_NAME})", body)}
        guarded = sorted(t for t in reads if (x := db.tables.get(t)) and x.rls)
        guarded += ["auth.users"] if "auth.users" in reads else []
        if safe or not guarded or name.split(".")[0] not in db.schemas or not db.default_access:
            continue
        found.append(Finding(
            title=f"The {name.removeprefix('public.')} view skips row security",
            severity=Severity.HIGH, category="access-control", detector="data-rules:supabase-view",
            file=file, line=line, evidence=f"create view {name} … from {', '.join(guarded)}",
            description=f"A view runs with its creator's rights, so it shows every row of {', '.join(guarded)} "
                        "to anyone who can call it, whatever that table's policies say.",
            fix=f"alter view {_quoted(name)} set (security_invoker = on);",
            cwe="CWE-863", confidence="medium", metadata={"table": name},
        ))
    if db.functions:  # one finding for the project: the fix is the same line each time
        names = [n.removeprefix("public.") for n in db.functions]
        file, line = next(iter(db.functions.values()))
        many = len(names) > 1
        found.append(Finding(
            title=f"{len(names)} database functions run with full rights and an open search path" if many else
                  f"The {names[0]} function runs with full rights and an open search path",
            severity=Severity.LOW, category="access-control", detector="data-rules:supabase-definer",
            file=file, line=line, evidence="security definer without search_path: " + ", ".join(names[:12])
            + (f" and {len(names) - 12} more" if len(names) > 12 else ""),
            description="A security definer function runs with its owner's rights. Without a fixed search path, "
                        "someone able to create objects can make it use their table or function instead of yours.",
            fix="Add  set search_path = ''  to "
                + ("each one" if many else "it") + " and write every table with its schema, like public.orders.",
            cwe="CWE-427", confidence="medium", metadata={"functions": names},
        ))
    return found


def _policy_findings(table: _Table, p: _Policy, storage: bool, personal: list[str]) -> Iterator[Finding]:
    short = "stored files" if storage else f"the {table.name.removeprefix('public.')} table"
    base = {"category": "access-control", "file": p.file, "line": p.line,
            "metadata": {"table": table.name, "policy": p.name}}
    if _EDITABLE.search(f"{p.using} {p.check}"):
        yield Finding(
            title=f"A policy on {short} trusts a field users can edit",
            severity=Severity.HIGH, detector="data-rules:supabase-user-metadata",
            evidence=f'policy "{p.name}" reads user_metadata',
            description="Anyone signed in can change their own user_metadata, so they can give themselves "
                        "whatever role or team this policy checks for.",
            fix="Keep roles in app_metadata, which only your server can change, or in a table of their own, "
                "and check that instead.",
            cwe="CWE-863", confidence="high", **base)
        return
    # What decides access: existing rows use USING, new ones WITH CHECK (which
    # falls back to USING when it isn't written).
    rule = (p.check or p.using) if p.command == "insert" else p.using
    if rule is None:
        return
    who = _audience(p, rule, storage)
    if who is None:
        return
    if p.command == "select" and (storage or not personal):
        return  # Public reading is often the point.
    if p.command == "insert" and storage and who == "signed-in":
        return  # Letting members upload is normal.
    people = "Anyone" if who == "anyone" else "Any signed-in user"
    does = _DOES[p.command].replace("row in", "file in").replace("row from", "file from") if storage else _DOES[p.command]
    # A very common slip: named for the server, but with no "to service_role" it
    # applies to everyone. The service key skips policies, so it never helped.
    meant_for_server = bool(re.search(r"(?i)service[_\s-]?role|\bbackend\b|\bserver\b", p.name))
    if p.command == "insert":
        severity = Severity.MEDIUM if meant_for_server else Severity.LOW  # a contact form looks like this too
    elif who == "anyone":
        severity = Severity.CRITICAL if personal and p.command == "all" else Severity.HIGH
    else:
        severity = Severity.HIGH if p.command != "select" else Severity.MEDIUM
    owner, shown = _owner(table), re.sub(r"\s+", " ", rule)[:160]
    fix = (f"Limit it to the owner: using ((select auth.uid()) = {owner})" if owner and not storage else
           "Limit it to the owner: using (bucket_id = '<bucket>' and (storage.foldername(name))[1] = "
           "(select auth.uid())::text)" if storage else
           "Replace the condition with one that checks whose row it is, such as "
           "using ((select auth.uid()) = user_id).")
    note = ""
    if meant_for_server:
        note = (" Its name says it's for your server, but it applies to everyone. Your server's key skips "
                "policies, so it never needed this one.")
        fix = f'drop policy "{p.name}" on {_quoted(table.name)};'
    elif p.command == "insert":
        note = " That's fine for something like a contact form, so check it's meant."
    yield Finding(
        title=f"{people} can {does} {short}",
        severity=severity, detector="data-rules:supabase-policy",
        evidence=f'policy "{p.name}" for {p.command}: {shown}',
        description=(f'The policy "{p.name}" ' + ("has no condition on who is asking." if who == "anyone" else
                     "only checks that someone is signed in, not whose data it is. Anyone can make an account."))
        + (f" The table holds {', '.join(personal[:4])}." if personal else "")
        + note,
        fix=fix, cwe="CWE-863", confidence="medium" if p.command == "insert" else "high", **base)


# --------------------------------------------------------------------------- #
# Firebase: Firestore / Storage rules
# --------------------------------------------------------------------------- #
_RULE_SKIP = re.compile(r"//[^\n]*|/\*.*?\*/|'(?:\\.|[^'\\\n])*'|\"(?:\\.|[^\"\\\n])*\"", re.S)
_RULE_TOKEN = re.compile(
    r"match\s+(?P<path>/(?:\{[^}]*\}|[^\s{])+)\s*\{"
    r"|allow\s+(?P<ops>[\w\s,]+?)\s*(?::\s*if\s+(?P<cond>[^;}]+?))?\s*(?:;|(?=\}))"
    r"|function\s+(?P<fn>\w+)\s*\((?P<args>[^)]*)\)\s*\{(?P<body>[^{}]*)\}"
    r"|(?P<open>\{)|(?P<close>\})", re.S)
_WRITES = {"write", "create", "update", "delete"}
_TIMER = re.compile(r"^request\.time<timestamp\.date\((\d+),(\d+),(\d+)\)$")
_FB_SIGNED_IN = re.compile(r"^(?:request\.)?auth(?:\.uid)?!=null$")


def _firebase_condition(cond: str | None, helpers: dict[str, str]) -> tuple[str | None, str]:
    """Who a condition lets in, plus the date it runs out, if it has one."""
    text = "true" if cond is None else re.sub(r"\s+", "", cond)
    for _ in range(3):  # isSignedIn() and friends
        new = re.sub(r"\b(\w+)\(\)", lambda m: helpers.get(m.group(1), m.group()), text)
        if new == text:
            break
        text = new
    while re.fullmatch(r"\([^()]*\)", text):
        text = text[1:-1]
    if text == "true":
        return "anyone", ""
    if m := _TIMER.match(text):
        try:
            until = datetime(*map(int, m.groups()), tzinfo=timezone.utc)
        except ValueError:
            return None, ""
        # Once the date has passed the rule denies everyone, which is safe.
        return ("anyone", f"{until:%d %B %Y}") if until > datetime.now(timezone.utc) else (None, "")
    if _FB_SIGNED_IN.match(text):
        return "signed-in", ""
    return None, ""


def analyze_firebase_rules(rel: str, text: str) -> list[Finding]:
    """Firestore and Cloud Storage security rules."""
    clean = _RULE_SKIP.sub(lambda m: _blank(m.group()) if m.group().startswith("/") else m.group(), text)
    storage = "firebase.storage" in clean
    helpers = {m.group("fn"): "(" + re.sub(r"\s+", "", r.group(1)) + ")"
               for m in _RULE_TOKEN.finditer(clean)
               if m.group("fn") and not m.group("args").strip()
               and (r := re.fullmatch(r"\s*return\s+(.+?);?\s*", m.group("body"), re.S))}
    found: list[Finding] = []
    stack: list[str | None] = []
    for m in _RULE_TOKEN.finditer(clean):
        if m.group("path"):
            stack.append(m.group("path"))
        elif m.group("open"):
            stack.append(None)
        elif m.group("close"):
            if stack:
                stack.pop()
        elif m.group("ops"):
            path = re.sub(r"^/(?:databases/\{\w+\}/documents|b/\{\w+\}/o)", "", "".join(p for p in stack if p))
            ops = {o.strip() for o in m.group("ops").split(",")}
            who, until = _firebase_condition(m.group("cond"), helpers)
            if who:
                line = clean.count("\n", 0, m.start()) + 1
                found.extend(_firebase_finding(rel, line, path, ops, who, until, storage, m.group()))
    return found


def _firebase_finding(rel: str, line: int, path: str, ops: set[str], who: str, until: str,
                      storage: bool, evidence: str) -> Iterator[Finding]:
    parts = [p for p in path.split("/") if p]
    everything = bool(parts) and bool(re.fullmatch(r"\{\w+=\*\*\}", parts[0]))
    names = [p for p in parts if not p.startswith("{")]
    changes = ops & _WRITES
    only_create = changes == {"create"}
    private = any(_PERSONAL_COLLECTION.match(n) for n in names)
    if not changes and not everything and not private:
        return  # Public reading is often the point.
    if who == "signed-in" and not everything and (only_create or (storage and not private)):
        return  # Letting members post or upload is normal.
    what = ("every file" if storage else "the whole database") if everything else f"/{'/'.join(names) or path.strip('/')}"
    does = "read and change" if changes and ops & {"read", "get", "list"} else "add to" if only_create else \
        "change" if changes else "read"
    people = "Anyone" if who == "anyone" else "Any signed-in user"
    if only_create:
        severity = Severity.LOW
    elif who == "anyone":
        severity = Severity.CRITICAL if everything and changes else \
            Severity.MEDIUM if storage and not changes else Severity.HIGH  # often just public images
    else:
        severity = Severity.HIGH if everything else Severity.MEDIUM
    owner = ("request.auth != null && request.auth.uid == userId" if storage or (names and names[-1].lower() == "users")
             else "request.auth != null && request.auth.uid == resource.data.ownerId")
    yield Finding(
        title=f"{people} can {does} {what}" + (" in Firebase" if everything else ""),
        severity=severity, category="access-control", detector="data-rules:firebase-rules",
        file=rel, line=line, evidence=re.sub(r"\s+", " ", evidence).strip()[:200],
        description=(f"This is Firebase's test mode. Until {until}, anyone with your project's public config can "
                     f"{does} it. After that everyone is locked out, including your app." if until else
                     "Nothing in this rule checks who is asking, and your project's config is in your web page "
                     "for anyone to copy." if who == "anyone" else
                     "This rule only checks that someone is signed in, not whose data it is. Anyone can make an account."),
        fix=f"Check whose data it is, for example:\nallow {', '.join(sorted(ops))}: if {owner};",
        cwe="CWE-862" if who == "anyone" else "CWE-863",
        confidence="medium" if only_create else "high", metadata={"path": path},
    )


def analyze_realtime_rules(rel: str, text: str) -> list[Finding]:
    """Realtime Database rules: JSON, with comments allowed."""
    clean = re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"',
                   lambda m: m.group() if m.group().startswith('"') else _blank(m.group()), text, flags=re.S)
    try:
        rules = json.loads(re.sub(r",(\s*[}\]])", r"\1", clean)).get("rules")
    except (ValueError, AttributeError):
        return []
    lines = clean.splitlines()
    found: list[Finding] = []

    def line_of(op: str, value, nth: int) -> int:
        pat = re.compile(rf'"\.{op}"\s*:\s*{re.escape(json.dumps(value))}')
        hits = [i for i, ln in enumerate(lines, 1) for _ in pat.finditer(ln)]
        return hits[min(nth, len(hits) - 1)] if hits else 1

    seen: dict[tuple[str, str], int] = {}

    def walk(node, path: list[str]) -> None:
        if not isinstance(node, dict):
            return
        open_ops: dict[str, tuple[set[str], int]] = {}
        for op in ("read", "write"):
            value = node.get(f".{op}")
            if value is None:
                continue
            key = (op, json.dumps(value))
            nth = seen.get(key, 0)
            seen[key] = nth + 1
            flat = re.sub(r"\s+", "", str(value)).lower()
            who = "anyone" if flat == "true" else "signed-in" if _FB_SIGNED_IN.match(flat) else None
            if who:
                ops, at = open_ops.get(who, (set(), line_of(op, value, nth)))
                open_ops[who] = (ops | {op}, at)
        for who, (ops, at) in open_ops.items():
            where = "/" + "/".join(path) if path else "/{all=**}"
            shown = ", ".join(f'".{o}": {json.dumps(node[f".{o}"])}' for o in sorted(ops))
            for f in _firebase_finding(rel, at, where.replace("$", "{") if path else where, ops, who, "", False, shown):
                f.detector = "data-rules:firebase-realtime"
                f.fix = ('Check whose data it is, for example under "users/$uid":\n'
                         '".read": "auth != null && auth.uid === $uid",\n".write": "auth != null && auth.uid === $uid"')
                found.append(f)
        for key, child in node.items():
            if not key.startswith("."):
                walk(child, [*path, key])

    walk(rules, [])
    return found


# --------------------------------------------------------------------------- #
# The service key: skips every rule above
# --------------------------------------------------------------------------- #
# Build tools copy variables with these prefixes into the page itself.
_PUBLIC_ENV = re.compile(
    r"\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC|PUBLIC|GATSBY)_\w*"
    r"(?:SERVICE_ROLE|SERVICE_KEY|SUPABASE_SECRET)\w*")
_CODE = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".vue", ".svelte", ".astro")


def _service_key_findings(rel: str, text: str) -> list[Finding]:
    m = _PUBLIC_ENV.search(text)
    if not m:
        return []
    return [Finding(
        title="The Supabase service key is sent to every visitor",
        severity=Severity.CRITICAL, category="secret", detector="data-rules:supabase-service-key",
        file=rel, line=text.count("\n", 0, m.start()) + 1, evidence=m.group(),
        description=f"{m.group()} starts with a prefix that puts its value inside your web page. The service key "
                    "skips every access rule, so whoever copies it can read, change and delete everything.",
        fix="Rename the variable without the public prefix, use it only on your server, and make a new key in "
            "the Supabase dashboard, because the old one may already be copied.",
        cwe="CWE-798", confidence="high", metadata={"variable": m.group()},
    )]


# --------------------------------------------------------------------------- #
def analyze_supabase(files: list[tuple[str, str]], schemas: set[str] | None = None) -> list[Finding]:
    """``files`` is (path, sql) in the order the database runs them."""
    db = _Database()
    if schemas is not None:
        db.schemas = schemas
    for rel, sql in files:
        for stmt, line in _statements(sql):
            _apply(db, stmt, rel, line)
    return _supabase_findings(db)


def _exposed_schemas(config: Path) -> set[str] | None:
    """[api] schemas from supabase/config.toml; None when it doesn't say."""
    try:
        import tomllib
    except ModuleNotFoundError:  # Python 3.10
        import tomli as tomllib

    try:
        api = tomllib.loads(config.read_text(encoding="utf-8")).get("api", {})
    except (OSError, ValueError):
        return None
    if api.get("enabled") is False:
        return set()
    return {str(s).lower() for s in api["schemas"]} if isinstance(api.get("schemas"), list) else None


def scan_data_rules(root: Path) -> list[Finding]:
    """Find and check every Supabase project and Firebase rules file under ``root``."""
    root = Path(root)
    found: list[Finding] = []

    def read(path: Path) -> str:
        try:
            return path.read_text(encoding="utf-8", errors="ignore") if path.stat().st_size <= MAX_FILE_BYTES else ""
        except OSError:
            return ""

    def rel(path: Path) -> str:
        return str(path.relative_to(root)).replace("\\", "/")

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORE_DIRS)
        here = Path(dirpath)
        if here.name.lower() == "supabase":
            # Migrations run in name order; declarative schema files describe the same tables.
            sql = [p for sub in ("migrations", "schemas") for p in sorted((here / sub).rglob("*.sql"))
                   if not p.name.lower().endswith((".down.sql", "_down.sql"))]
            if sql:
                found.extend(analyze_supabase([(rel(p), read(p)) for p in sql], _exposed_schemas(here / "config.toml")))
        for fn in sorted(filenames):
            low, path = fn.lower(), here / fn
            if low.endswith(".rules"):
                text = read(path)
                if "cloud.firestore" in text or "firebase.storage" in text:
                    found.extend(analyze_firebase_rules(rel(path), text))
            elif low.endswith(".rules.json") or low in ("database-rules.json", "firebase-rules.json"):
                found.extend(analyze_realtime_rules(rel(path), read(path)))
            elif low.endswith(_CODE) or low.startswith(".env"):
                found.extend(_service_key_findings(rel(path), read(path)))
    return found
