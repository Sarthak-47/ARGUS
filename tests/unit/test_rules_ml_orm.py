"""Model-loading and ORM raw-SQL rules: each fires on the unsafe form and not on the safe one."""

from __future__ import annotations

import pytest

from argus.scanner.rules_builtin import scan_rules

CASES = [
    # (rule id, filename, vulnerable line, safe line)
    ("py-torch-load-unsafe", "m.py", "m = torch.load(path)", "m = torch.load(path, weights_only=True)"),
    ("py-pickle-family-load", "m.py", "clf = joblib.load(f)", "clf = json.load(f)"),
    ("py-pickle-family-load", "m.py", "df = pd.read_pickle(p)", "df = pd.read_csv(p)"),
    ("py-numpy-allow-pickle", "m.py", "a = np.load(p, allow_pickle=True)", "a = np.load(p)"),
    ("py-keras-unsafe-load", "m.py", "m = keras.models.load_model(p, safe_mode=False)",
     "m = keras.models.load_model(p)"),
    ("py-trust-remote-code", "m.py", 'AutoModel.from_pretrained(name, trust_remote_code=True)',
     "AutoModel.from_pretrained(name)"),
    ("py-django-extra-rawsql", "v.py", 'qs.extra(where=["id = %s" % uid])',
     'qs.extra(where=["id = %s"], params=[uid])'),
    ("py-django-extra-rawsql", "v.py", 'RawSQL(f"SELECT x FROM t WHERE id={uid}", ())',
     'RawSQL("SELECT x FROM t WHERE id=%s", (uid,))'),
    ("js-prisma-raw-unsafe", "a.ts", "await prisma.$queryRawUnsafe(`SELECT * FROM u WHERE id=${id}`)",
     "await prisma.$queryRaw`SELECT * FROM u WHERE id=${id}`"),
    ("js-knex-raw-builder", "a.js", "knex('u').whereRaw(`id = ${id}`)", "knex('u').whereRaw('id = ?', [id])"),
    ("rb-activerecord-interpolation", "a.rb", 'User.where("name = \'#{params[:n]}\'")',
     'User.where("name = ?", params[:n])'),
    ("php-raw-query-interpolation", "a.php", 'DB::select("select * from u where id = $id");',
     "DB::select('select * from u where id = ?', [$id]);"),
    ("go-sql-sprintf", "a.go", 'db.Query(fmt.Sprintf("SELECT * FROM u WHERE id=%s", id))',
     'db.Query("SELECT * FROM u WHERE id=$1", id)'),
    ("go-sql-sprintf", "a.go", 'db.Where("name = \'" + name + "\'").Find(&u)', 'db.Where("name = ?", name).Find(&u)'),
]


def _ids(tmp_path, name, line):
    (tmp_path / name).write_text(line + "\n", encoding="utf-8")
    return {f.detector for f in scan_rules(tmp_path)}


@pytest.mark.parametrize("rule,name,bad,good", CASES)
def test_rule_fires_on_unsafe_form(tmp_path, rule, name, bad, good):
    # A value from the visitor is followed, and then that report takes the rule's place.
    assert {f"rule:{rule}", "follow:sql"} & _ids(tmp_path, name, bad)


@pytest.mark.parametrize("rule,name,bad,good", CASES)
def test_rule_quiet_on_safe_form(tmp_path, rule, name, bad, good):
    assert f"rule:{rule}" not in _ids(tmp_path, name, good)


def test_sqlalchemy_text_needs_sqlalchemy_in_file(tmp_path):
    line = 'conn.execute(text(f"SELECT * FROM u WHERE id={uid}"))'
    assert "rule:py-sqlalchemy-text-built" in _ids(tmp_path, "a.py", "from sqlalchemy import text\n" + line)
    (tmp_path / "a.py").unlink()
    assert "rule:py-sqlalchemy-text-built" not in _ids(tmp_path, "b.py", 'label = text(f"Hi {name}")')
