"""License policy: SPDX expressions, npm lockfile and PyPI metadata, and the CI gate."""

from __future__ import annotations

import json

import httpx
import pytest

from argus.scanner.licenses import LicensePolicy, judge, parse_license_policy, pypi_license, scan_licenses

POLICY = LicensePolicy(deny=["GPL-*", "AGPL-*"], allow=["MIT", "Apache-2.0", "BSD-*", "ISC"])


@pytest.mark.parametrize("expr,verdict", [
    ("MIT", "ok"), ("mit", "ok"), ("BSD-3-Clause", "ok"),
    ("GPL-3.0-only", "denied"), ("AGPL-3.0-or-later", "denied"),
    ("MPL-2.0", "not-allowed"),
    ("MIT OR GPL-3.0-only", "ok"),             # pick the acceptable side
    ("MIT AND GPL-3.0-only", "denied"),        # both apply
    ("(MIT OR Apache-2.0) AND BSD-2-Clause", "ok"),
    ("(GPL-2.0-only OR MPL-2.0)", "denied"),
])
def test_judge(expr, verdict):
    assert judge(expr, POLICY) == verdict


def test_deny_only_policy_allows_everything_else():
    assert judge("MPL-2.0", LicensePolicy(deny=["GPL-*"])) == "ok"


def test_parse_policy_table():
    p = parse_license_policy({"licenses": {"deny": ["GPL-*"], "unknown": "IGNORE"}})
    assert p.deny == ["GPL-*"] and p.allow == [] and p.unknown == "ignore" and p.active
    assert not parse_license_policy({"default": "warn"}).active


def _lock(tmp_path):
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app"},
        "node_modules/left-pad": {"version": "1.3.0", "license": "WTFPL"},
        "node_modules/react": {"version": "18.2.0", "license": "MIT"},
        "node_modules/readline-gpl": {"version": "2.0.0", "license": "GPL-3.0-only"},
        "node_modules/mystery": {"version": "0.0.1"}}}), encoding="utf-8")
    return ["package-lock.json"]


def test_npm_lockfile_licenses(tmp_path):
    findings, _ = scan_licenses(tmp_path, _lock(tmp_path), POLICY)
    by = {f.detector: f for f in findings}
    assert by["license:denied"].severity.value == "HIGH" and "readline-gpl@2.0.0" in by["license:denied"].title
    assert "left-pad" in by["license:not-allowed"].title
    assert "mystery@0.0.1" in by["license:unknown"].evidence
    assert not any("react" in f.title for f in findings)


def test_unknown_ignore(tmp_path):
    p = LicensePolicy(deny=["GPL-*"], unknown="ignore")
    assert {f.detector for f in scan_licenses(tmp_path, _lock(tmp_path), p)[0]} == {"license:denied"}


def test_pypi_metadata_sources(monkeypatch):
    infos = {
        "a": {"license_expression": "Apache-2.0"},
        "b": {"license": "MIT"},
        "c": {"license": "Copyright...\n" * 30, "classifiers": ["License :: OSI Approved :: GNU General Public License v3 (GPLv3)"]},
        "d": {"license": "UNKNOWN", "classifiers": []},
    }
    def handle(req):
        name = req.url.path.split("/")[2]
        return httpx.Response(200, json={"info": infos[name]})
    client = httpx.Client(transport=httpx.MockTransport(handle))
    assert [pypi_license(n, None, client) for n in "abcd"] == ["Apache-2.0", "MIT", "GPL-3.0-only", None]


def test_policy_file_gates_the_scan(tmp_path):
    from typer.testing import CliRunner

    from argus.cli.main import app

    _lock(tmp_path)
    (tmp_path / ".argus-policy.toml").write_text(
        'default = "warn"\n[licenses]\ndeny = ["GPL-*"]\nunknown = "ignore"\n'
        '[[rules]]\ncategory = "license"\naction = "fail"\n', encoding="utf-8")
    res = CliRunner().invoke(app, ["scan", str(tmp_path), "--depth", "quick"])
    assert res.exit_code != 0, res.output
    assert "readline-gpl" in res.output
