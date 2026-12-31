"""Login-token rules and SQL strings that span lines."""

from __future__ import annotations

import pytest

from argus.scanner.rules_builtin import _scan_file


def ids(lang: str, text: str, rel: str = "src/a") -> list[str]:
    return [f.detector.split(":")[1] for f in _scan_file(rel, lang, text)]


@pytest.mark.parametrize("lang, line, rule", [
    ("JavaScript", "const t = jwt.sign({ id: user.id, role: 'x' }, 'hunter');", "jwt-literal-secret"),
    ("TypeScript", 'jwt.verify(req.headers.get("x"), "abc123")', "jwt-literal-secret"),
    ("Python", 'jwt.encode({"id": 1}, "abc123", algorithm="HS256")', "jwt-literal-secret"),
    ("TypeScript", "secret: process.env.JWT_SECRET || 'superSecret',", "secret-fallback"),
    ("JavaScript", "const s = process.env['SESSION_SECRET'] ?? \"dev\"", "secret-fallback"),
    ("Python", 'KEY = os.getenv("JWT_SECRET", "changeit")', "secret-fallback"),
    ("Python", 'jwt.decode(t, options={"verify_signature": False})', "jwt-not-verified"),
    ("JavaScript", "jwt.verify(t, key, { algorithms: ['none'] })", "jwt-not-verified"),
])
def test_token_rules_fire(lang, line, rule):
    assert ids(lang, line) == [rule]
    assert ids(lang, line, "tests/a.js") == []


@pytest.mark.parametrize("lang, line", [
    ("JavaScript", "jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '1h' })"),
    ("JavaScript", "const s = process.env.JWT_SECRET;"),
    ("JavaScript", "const s = process.env.SESSION_SECRET_SAMESITE || 'lax'"),
    ("JavaScript", "const s = process.env.JWT_SECRET || ''"),
    ("Python", 'jwt.decode(token, SECRET_KEY, algorithms=["HS256"])  # not {"verify_signature": False}'),
    ("Python", 'jwt.encode(payload, settings.secret, algorithm="HS256")'),
])
def test_token_rules_stay_quiet(lang, line):
    assert ids(lang, line) == []


def test_sql_over_lines():
    js = "const rows = await pool.query(\n  `SELECT *\n   FROM users\n   WHERE id = ${req.params.id}`);"
    [f] = _scan_file("a.js", "JavaScript", js)
    assert (f.detector, f.line, f.cwe) == ("rule:sql-over-lines", 2, "CWE-89")
    py = 'x = 1\nq = f"""\n  SELECT * FROM users\n  WHERE id = {user_id}\n"""\n'
    assert ids("Python", py) == ["sql-over-lines"]


@pytest.mark.parametrize("lang, text", [
    ("JavaScript", "sql`SELECT *\n FROM users WHERE id = ${id}`"),
    ("TypeScript", "prisma.$queryRaw<User[]>`SELECT *\n FROM users WHERE id = ${id}`"),
    ("JavaScript", "db.query(`SELECT *\n FROM ${TABLE_NAME} WHERE id IN (${placeholders})`, ids)"),
    ("JavaScript", "db.query(`UPDATE users SET ${updates.join(', ')}\n WHERE id = $${params.length}`, params)"),
    ("JavaScript", "const s = `Select a plan\n from the list, ${name}`"),
    ("Python", 'q = f"""\n SELECT * FROM {table}\n"""'),
    ("Python", 'q = f"""\n Hello {name}, update your settings\n"""'),
])
def test_sql_over_lines_stays_quiet(lang, text):
    assert "sql-over-lines" not in ids(lang, text)
