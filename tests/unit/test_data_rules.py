"""Supabase and Firebase access rules: each check fires on the open rule and not on the closed one."""

from __future__ import annotations

import base64
import json

import pytest

from argus.models import Severity
from argus.scanner.data_rules import (
    analyze_firebase_rules, analyze_realtime_rules, analyze_supabase, scan_data_rules,
)
from argus.scanner.secrets import _scan_text

TABLE = "create table public.notes (id bigint primary key, user_id uuid, body text);\n"
ON = "alter table public.notes enable row level security;\n"


def sql(*files: str):
    return analyze_supabase([(f"supabase/migrations/{i}.sql", s) for i, s in enumerate(files)])


def kinds(found) -> list[str]:
    return [f.detector.split(":")[1] for f in found]


# ---- row security --------------------------------------------------------- #
def test_table_without_row_security():
    [f] = sql(TABLE)
    assert f.detector == "data-rules:supabase-rls-off"
    assert f.severity is Severity.HIGH and f.line == 1
    assert "enable row level security" in f.fix and "auth.uid()) = user_id" in f.fix


def test_personal_columns_make_it_critical():
    [f] = sql("create table profiles (id uuid, email text, phone_number text);")
    assert f.severity is Severity.CRITICAL
    assert "email, phone_number" in f.description


@pytest.mark.parametrize("later", [
    ON,
    'ALTER TABLE IF EXISTS "public"."notes" ENABLE ROW LEVEL SECURITY;',
    "alter table notes force row level security, enable row level security;",
    "drop table if exists notes cascade;",
    "alter table notes set schema private;",
    "revoke all on table public.notes from anon, authenticated;",
    "revoke all on all tables in schema public from anon, authenticated, public;",
    "do $$ begin alter table public.notes enable row level security; end $$;",
])
def test_a_later_migration_closes_it(later):
    assert sql(TABLE, later) == []


@pytest.mark.parametrize("later", [
    "-- alter table notes enable row level security;",
    "/* alter table notes enable row level security; */",
    "comment on table notes is 'alter table notes enable row level security;';",
    "alter table other enable row level security;",
    "revoke all on table notes from anon;",           # signed-in users still get in
    "revoke truncate on table notes from anon, authenticated;",
])
def test_it_stays_open(later):
    assert kinds(sql(TABLE, later)) == ["supabase-rls-off"]


def test_switched_off_again_and_repeated_create():
    assert kinds(sql(TABLE, ON, "alter table notes disable row level security;")) == ["supabase-rls-off"]
    assert sql(TABLE, ON, TABLE.replace("table", "table if not exists", 1)) == []


def test_new_tables_not_exposed_by_default():
    off = "alter default privileges for role postgres in schema public revoke select, insert on tables from anon, authenticated;"
    assert sql(off, TABLE) == []
    assert kinds(sql(off, TABLE, "grant select on public.notes to anon;")) == ["supabase-rls-off"]


def test_script_that_turns_it_on_lowers_the_claim():
    [f] = sql(TABLE, "do $$ declare t text; begin for t in select 'x' loop "
                     "execute format('alter table %I enable row level security', t); end loop; end $$;")
    assert f.confidence == "low" and f.severity is Severity.MEDIUM


def test_policies_without_row_security_are_called_out():
    [f] = sql(TABLE, 'create policy "mine" on notes using (auth.uid() = user_id);')
    assert "1 access policy, but" in f.description


def test_semicolons_and_quotes_do_not_shift_lines():
    [f] = sql("-- it's; tricky\ncreate function f() returns text language sql as $x$ select ';' ; $x$;\n\n" + TABLE)
    assert f.line == 4


# ---- policies ------------------------------------------------------------- #
@pytest.mark.parametrize("policy, severity", [
    ("for all using (true)", Severity.HIGH),
    ("using (true) with check (true)", Severity.HIGH),
    ("for update to anon using ( (true) )", Severity.HIGH),
    ("for delete to authenticated using (true)", Severity.HIGH),
    ("for update using (auth.role() = 'authenticated')", Severity.HIGH),
    ("for delete using ((select auth.uid()) is not null)", Severity.HIGH),
    ("for insert with check (true)", Severity.LOW),
])
def test_open_policies(policy, severity):
    [f] = sql(TABLE, ON, f'create policy "p" on notes {policy};')
    assert (f.detector, f.severity) == ("data-rules:supabase-policy", severity)


@pytest.mark.parametrize("policy", [
    "for select using (true)",                                   # public reading, nothing personal
    "for all using (auth.uid() = user_id)",
    "for all to authenticated using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id)",
    "for all to service_role using (true)",
    "as restrictive for all using (true)",
    "for update using (auth.uid() is not null and auth.uid() = user_id)",
    "for update using ((auth.uid() = user_id) or (is_admin()))",
])
def test_narrow_policies(policy):
    assert sql(TABLE, ON, f'create policy "p" on notes {policy};') == []


def test_reading_personal_data():
    base = ["create table profiles (id uuid, email text);", "alter table profiles enable row level security;"]
    [anyone] = sql(*base, "create policy p on profiles for select using (true);")
    [member] = sql(*base, "create policy p on profiles for select to authenticated using (true);")
    assert anyone.severity is Severity.HIGH and member.severity is Severity.MEDIUM
    assert member.title.startswith("Any signed-in user can read")


def test_dropped_and_changed_policies():
    bad = 'create policy "p" on notes for all using (true);'
    assert sql(TABLE, ON, bad, 'drop policy if exists "p" on public.notes;') == []
    assert sql(TABLE, ON, bad, 'alter policy "p" on notes using (auth.uid() = user_id);') == []


def test_user_metadata_is_not_trusted():
    [f] = sql(TABLE, ON, "create policy p on notes for select using "
                         "((auth.jwt() -> 'user_metadata' ->> 'role') = 'admin');")
    assert f.detector == "data-rules:supabase-user-metadata"
    assert sql(TABLE, ON, "create policy p on notes for select using "
                          "((auth.jwt() -> 'app_metadata' ->> 'role') = 'admin');") == []


def test_storage_policies():
    bad = "create policy p on storage.objects for {} using (bucket_id = 'files'{});"
    assert kinds(sql(bad.format("delete", ""))) == ["supabase-policy"]
    assert sql(bad.format("select", "")) == []
    assert sql(bad.format("delete", " and (storage.foldername(name))[1] = auth.uid()::text")) == []


def test_views_and_definer_functions():
    view = "create view public.v {} as select * from notes;"
    assert kinds(sql(TABLE, ON, view.format(""))) == ["supabase-view"]
    assert sql(TABLE, ON, view.format("with (security_invoker = on)")) == []
    assert sql(TABLE, ON, view.format(""), "alter view v set (security_invoker = true);") == []
    fn = "create or replace function public.f() returns void language plpgsql security definer {} as $$ begin end $$;"
    assert kinds(sql(fn.format(""))) == ["supabase-definer"]
    assert sql(fn.format("set search_path = ''")) == []


# ---- Firebase ------------------------------------------------------------- #
def rules(body: str, service: str = "cloud.firestore", root: str = "/databases/{database}/documents"):
    return analyze_firebase_rules(
        "firestore.rules", f"rules_version = '2';\nservice {service} {{\n  match {root} {{\n{body}\n  }}\n}}\n")


def test_firestore_wide_open():
    [f] = rules("    match /{document=**} {\n      allow read, write: if true;\n    }")
    assert f.severity is Severity.CRITICAL and f.line == 5
    assert f.title == "Anyone can read and change the whole database in Firebase"


def test_firestore_test_mode_date():
    rule = "match /{{document=**}} {{ allow read, write: if request.time < timestamp.date({}, 1, 30); }}"
    [f] = rules(rule.format(2199))
    assert "30 January 2199" in f.description
    assert rules(rule.format(2020)) == []  # already locked


def test_firestore_signed_in_only_through_a_helper():
    helper = "function isSignedIn() { return request.auth != null; }\n"
    [f] = rules(helper + "match /orders/{id} { allow read, write: if isSignedIn(); }")
    assert f.severity is Severity.MEDIUM and "/orders" in f.title


@pytest.mark.parametrize("body", [
    "match /posts/{id} { allow read: if true; }",
    "match /posts/{id} { allow read; allow write: if false; }",
    "match /users/{uid} { allow read, write: if request.auth != null && request.auth.uid == uid; }",
    "// match /{document=**} { allow read, write: if true; }",
    "match /{document=**} { allow read, write: if false; }",
    "match /orders/{id} { allow read: if request.auth.token.admin == true; }",
])
def test_firestore_closed_rules(body):
    assert rules(body) == []


def test_firestore_nested_paths_and_siblings():
    found = rules("match /a/{x} { allow read: if false; }\nmatch /users/{u} { match /private/{p} { allow get: if true; } }")
    assert [f.metadata["path"] for f in found] == ["/users/{u}/private/{p}"]


def test_storage_rules():
    [f] = rules("match /{allPaths=**} { allow read, write; }", "firebase.storage", "/b/{bucket}/o")
    assert "every file" in f.title


def test_realtime_database():
    [f] = analyze_realtime_rules("database.rules.json", '{\n // open\n "rules": {\n  ".read": true,\n  ".write": true,\n }\n}')
    assert f.severity is Severity.CRITICAL and f.line == 4
    good = {"rules": {"users": {"$uid": {".read": "auth != null && auth.uid === $uid"}}, "posts": {".read": True}}}
    assert analyze_realtime_rules("database.rules.json", json.dumps(good)) == []
    [m] = analyze_realtime_rules("r.json", json.dumps({"rules": {"messages": {".read": "auth != null"}}}))
    assert m.severity is Severity.MEDIUM
    assert analyze_realtime_rules("r.json", "[]") == analyze_realtime_rules("r.json", "{oops") == []


# ---- keys ----------------------------------------------------------------- #
def _key(role: str, iss: str = "supabase") -> str:
    def part(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
    return ".".join((part({"alg": "HS256", "typ": "JWT"}), part({"iss": iss, "ref": "abcdefgh", "role": role}), "s" * 43))


def test_supabase_keys_are_told_apart():
    [f] = _scan_text("a.ts", f'const k = "{_key("service_role")}"')
    assert f.severity is Severity.CRITICAL and "Supabase service key" in f.title
    assert _scan_text("a.ts", f'const k = "{_key("anon")}"') == []
    assert _scan_text("a.ts", f'const k = "{_key("service_role", "supabase-demo")}"') == []
    [other] = _scan_text("a.ts", f'const k = "{_key("anon", "someone-else")}"')
    assert "JWT" in other.title


# ---- the whole folder ----------------------------------------------------- #
def test_scan_finds_the_files(tmp_path):
    def put(name, text):
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    put("web/supabase/migrations/1_a.sql", TABLE)
    put("web/supabase/migrations/1_a.down.sql", "drop table notes;")
    put("web/node_modules/x/supabase/migrations/1.sql", TABLE)
    put("firestore.rules", "service cloud.firestore { match /databases/{d}/documents { match /{x=**} { allow read; } } }")
    put("web/lib/admin.ts", "createClient(url, process.env.NEXT_PUBLIC_SUPABASE_SERVICE_ROLE_KEY!)")
    put("web/lib/ok.ts", "createClient(url, process.env.SUPABASE_SERVICE_ROLE_KEY!)")
    put("other.sql", TABLE)
    found = {(f.file, f.detector.split(":")[1]) for f in scan_data_rules(tmp_path)}
    assert found == {("web/supabase/migrations/1_a.sql", "supabase-rls-off"), ("firestore.rules", "firebase-rules"),
                     ("web/lib/admin.ts", "supabase-service-key")}
    assert all(f.compliance for f in scan_data_rules(tmp_path))
    put("web/supabase/config.toml", '[api]\nschemas = ["api"]\n')
    assert "supabase-rls-off" not in kinds(scan_data_rules(tmp_path))


def test_noise_is_kept_down():
    fn = "create function {}() returns void language sql security definer as $$ select 1 $$;"
    [f] = sql(*(fn.format(n) for n in ("a", "b", "c")))
    assert f.title.startswith("3 database functions") and "a, b, c" in f.evidence
    assert rules("match /posts/{id} { allow create: if request.auth != null; }") == []
    assert [f.severity for f in rules("match /posts/{id} { allow create; }")] == [Severity.LOW]


def test_policy_named_for_the_server_but_open_to_everyone():
    [f] = sql(TABLE, ON, 'create policy "Service role can insert" on notes for insert with check (true);')
    assert f.severity is Severity.MEDIUM
    assert f.fix == 'drop policy "Service role can insert" on public.notes;'
    assert sql(TABLE, ON, 'create policy "Service role can insert" on notes for insert to service_role with check (true);') == []


def test_columns_about_an_address_are_not_personal():
    base = "create table t (id int, {} text); alter table t enable row level security;"
    read = "create policy p on t for select using (true);"
    assert sql(base.format("email_domain"), read) == [] == sql(base.format("stripe_price_id"), read)
    assert len(sql(base.format("author_email"), read)) == 1


def test_points_at_the_line_that_switched_it_off():
    [f] = sql(TABLE, ON + "\nalter table notes disable row level security;")
    assert (f.file, f.line) == ("supabase/migrations/1.sql", 3)
    assert "disable row level security" in f.evidence


def test_config_that_names_a_variable_is_not_a_secret():
    assert _scan_text("supabase/config.toml", 'auth_token = "env(TWILIO_AUTH_TOKEN)"') == []
    assert len(_scan_text("supabase/config.toml", 'auth_token = "' + "q8Zk2" * 6 + '"')) == 1
