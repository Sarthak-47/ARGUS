"""Holes the code checks find by reading, and look-alikes they must leave alone."""

from __future__ import annotations

import base64
import json
import time

import pytest

from argus.scanner.rules_builtin import _scan_file
from argus.scanner.secrets import _scan_text


def _rules(name: str, text: str, lang: str = "JavaScript") -> set[str]:
    return {f.detector.split(":", 1)[1] for f in _scan_file(name, lang, text)}


@pytest.mark.parametrize("rule, name, lang, text", [
    ("sql-over-lines", "a.js", "JavaScript", "var q = \"SELECT name FROM Users WHERE login='\" + req.body.login + \"'\";"),
    ("sql-over-lines", "a.js", "JavaScript", "const q = `INSERT INTO notes (body) VALUES ('${req.body.note}')`;"),
    ("sql-over-lines", "a.py", "Python", "q = f\"SELECT * FROM users WHERE username = '{username}'\"\nrun(q)"),
    ("nosql-where", "a.js", "JavaScript", "find({ $where: `this.userId == ${id}` })"),
    ("js-unserialize", "a.js", "JavaScript", "const s = require('node-serialize')\ns.unserialize(req.body.x)"),
    ("js-xxe", "a.js", "JavaScript", "libxmljs.parseXmlString(file, {noent:true,noblanks:true})"),
    ("template-no-escape", "a.js", "JavaScript", "swig.setDefaults({ autoescape: false })"),
    ("ejs-raw-output", "a.ejs", "HTML", "<td><%- product.name %></td>"),
    ("page-innerhtml", "a.ejs", "HTML", "cell.innerHTML = users[i].name;"),
    ("slow-regex", "a.js", "JavaScript", "const re = /([0-9]+)+\\#/;"),
    ("app-secret-literal", "a.py", "Python", "app.config['SECRET_KEY'] = 'random'"),
    ("session-secret-literal", "a.js", "JavaScript", "app.use(session({\n  secret: 'keyboard cat',\n  resave: true\n}))"),
    ("request-to-visitor-url", "a.js", "JavaScript", "const url = req.query.url + req.query.symbol;\nneedle.get(url, cb)"),
    ("request-to-visitor-url", "a.js", "JavaScript", "const { url } = await req.json()\nconst r = await fetch(url)"),
    ("request-to-visitor-url", "a.py", "Python", "url = request.args.get('url')\nreturn requests.get(url).text"),
    ("js-child-process", "a.js", "JavaScript", "const { exec } = require('child_process')\nexec('ping ' + host)"),
])
def test_hole_is_found(rule, name, lang, text):
    assert rule in _rules(name, text, lang)


@pytest.mark.parametrize("name, lang, text", [
    ("a.js", "JavaScript", "db.query('SELECT * FROM users WHERE id = $1', [id])"),
    ("a.js", "JavaScript", "const t = 'Select a plan from the list: ' + plan"),
    ("a.js", "JavaScript", "const rows = await sql`SELECT * FROM t WHERE id = ${id}`"),
    ("a.js", "JavaScript", "const q = '' + name"),  # an empty string used to crash the check
    ("a.js", "JavaScript", "const m = pattern.exec(text)"),
    ("a.ts", "TypeScript", "async function exec(command: string) { return sandbox.run(command) }"),
    ("a.js", "JavaScript", "const s = superjson.unserialize(data)"),
    ("a.js", "JavaScript", "app.use(session({ secret: process.env.SESSION_SECRET }))"),
    ("a.js", "JavaScript", "const { url } = req.body\nif (!allowedHosts.has(new URL(url).hostname)) return\nawait fetch(url)"),
    ("a.js", "JavaScript", "const id = req.params.id\nawait fetch(`${API}/items/${id}`)"),
    ("a.ejs", "HTML", "<%- include('partials/header') %><%- body %>"),
    ("a.js", "JavaScript", "const re = /^([a-z]+)-([0-9]+)$/;"),
    ("a.py", "Python", "app.config['SECRET_KEY'] = os.environ['SECRET_KEY']"),
    ("tests/conftest.py", "Python", "app.config['SECRET_KEY'] = 'test'"),
])
def test_lookalike_is_left_alone(name, lang, text):
    assert _rules(name, text, lang) == set()


def test_unverified_token_is_not_called_a_tls_problem():
    assert _rules("a.py", "jwt.decode(token, verify=False)", "Python") == {"jwt-not-verified"}
    assert "verify-disabled" in _rules("a.py", "requests.get(url, verify=False)", "Python")


def test_one_hole_seen_by_two_rules_is_reported_once():
    line = "c.execute(\"SELECT * FROM users WHERE name = '%s'\" % name)"
    assert len([f for f in _scan_file("a.py", "Python", line) if f.cwe == "CWE-89"]) == 1


def test_session_secret_is_not_repeated_in_the_report():
    found = _scan_file("a.js", "JavaScript", "app.use(session({\n  secret: 'keyboard cat'\n}))")
    assert found and all("keyboard" not in f.evidence for f in found)


# ----- secrets -----

def _jwt(exp: float) -> str:
    def part(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return ".".join((part({"alg": "HS256", "typ": "JWT"}), part({"sub": "1", "exp": exp}), "c2lnbmF0dXJlLXBhcnQ"))


ODD = "q7Rk2ZxV9bLm4TnW8cYp3HsJ"  # looks random, matches no known key


@pytest.mark.parametrize("name, line", [
    ("tests/user.test.js", "const password = 'password1!';"),
    ("src/roles.js", "RESET_PASSWORD: 'resetPassword',"),
    ("deploy.yml", "run: vercel build --token=\"$VERCEL_TOKEN\""),
    ("a.py", "return f\"postgresql://{user}:{password}@{host}/{name}\""),
    ("docker-compose.yml", "DATABASE_URL: postgres://postgres:postgres@db:5432/app"),
    ("a.py", "status_code=HTTP_422_UNPROCESSABLE_ENTITY,"),
    ("a.js", "const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'"),
    ("CHANGELOG.md", f"* a change ([{ODD}](link))"),
    ("a.js", f"const img = 'https://cdn.example.org/{ODD}'"),
    ("a.js", f"token: '{_jwt(1_500_000_000)}'"),  # expired years ago
])
def test_harmless_value_is_not_called_a_secret(name, line):
    assert _scan_text(name, line) == []


@pytest.mark.parametrize("name, line, detector", [
    ("src/config.js", "const password = 'Tr0ub4dor&3x';", "secrets"),
    ("tests/a.test.js", "const key = 'AKIA" + "Q7" * 8 + "';", "secrets"),  # a real format counts in tests too
    ("a.py", "DB = 'postgresql://admin:Tr0ub4dor3x@db.shop.io:5432/app'", "secrets"),
    ("a.py", "DB = 'postgresql://app:Tr0ub4dor3x@localhost/app'", "secrets"),
    ("a.js", f"token: '{_jwt(time.time() + 10 ** 8)}'", "secrets"),
    ("a.js", f"const k = '{ODD}'", "secrets-entropy"),
])
def test_real_secret_is_still_reported(name, line, detector):
    assert [f.detector for f in _scan_text(name, line)] == [detector]


def test_many_odd_strings_in_one_file_are_one_entry_that_lists_the_rest():
    found = _scan_text("data.json", "\n".join(f'"id{i}": "{ODD}{i}"' for i in range(15)))
    assert len(found) == 1 and found[0].line == 1
    assert found[0].metadata["also_on_lines"] == list(range(2, 16))
    assert "and 4 more" in found[0].description
