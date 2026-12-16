"""Package reputation: malware via OSV MAL- advisories, and names missing from the registry.

All HTTP goes through a mock transport, so these tests never touch the network.
"""

from __future__ import annotations

import json

import httpx
import pytest

from argus.scanner.packages import check_package, collect_dependencies, scan_packages

PRIVATE = {"internal-billing-lib", "corp-utils"}   # names "not on the registry"
MALICIOUS = {("npm", "evil-colors", "1.4.4"), ("pypi", "requestz", None)}


@pytest.fixture(autouse=True)
def online(monkeypatch):
    monkeypatch.delenv("ARGUS_OFFLINE", raising=False)


def _handler(seen):
    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        url = str(request.url)
        if url.endswith("/v1/querybatch"):
            results = []
            for q in json.loads(request.content)["queries"]:
                eco = "npm" if q["package"]["ecosystem"] == "npm" else "pypi"
                key = (eco, q["package"]["name"], q.get("version"))
                results.append({"vulns": [{"id": "MAL-2025-1"}, {"id": "GHSA-x"}]} if key in MALICIOUS else {})
            return httpx.Response(200, json={"results": results})
        if "/v1/vulns/" in url:
            return httpx.Response(200, json={"summary": "Steals credentials on install",
                                             "affected": [{"versions": ["1.4.4"]}]})
        if any(p in url for p in PRIVATE):
            return httpx.Response(404)
        if "registry.npmjs.org/brand-new-pkg" in url:
            return httpx.Response(200, json={"time": {"created": "2099-01-01T00:00:00Z"}})
        return httpx.Response(200, json={"latest": "1.0.0"})
    return handle


def _client(seen):
    return httpx.Client(transport=httpx.MockTransport(_handler(seen)))


def _repo(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {
        "express": "^4.18.0", "internal-billing-lib": "1.0.0", "@corp/ui": "2.0.0",
        "local": "file:../local", "gh": "user/repo"}}), encoding="utf-8")
    (tmp_path / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "": {"name": "app"},
        "node_modules/express": {"version": "4.18.2"},
        "node_modules/evil-colors": {"version": "1.4.4"}}}), encoding="utf-8")
    (tmp_path / "requirements.txt").write_text(
        "--extra-index-url https://pypi.corp.example/simple\nrequests==2.32.0\ncorp-utils==1.2\nrequestz\n",
        encoding="utf-8")
    (tmp_path / ".npmrc").write_text("@corp:registry=https://npm.corp.example/\n", encoding="utf-8")
    return ["package.json", "package-lock.json", "requirements.txt"]


def test_inventory_reads_locks_and_skips_local_refs(tmp_path):
    deps, extra = collect_dependencies(tmp_path, _repo(tmp_path))
    names = {(d.eco, d.name, d.version) for d in deps}
    assert ("npm", "evil-colors", "1.4.4") in names and ("npm", "express", None) in names
    assert not any(d.name in ("local", "gh") for d in deps)
    assert extra == {"requirements.txt"}


def test_scan_flags_malware_and_missing_names(tmp_path):
    seen = []
    findings, notes = scan_packages(tmp_path, _repo(tmp_path), client=_client(seen))
    by = {(f.detector, f.evidence.split(" ")[0]): f for f in findings}
    mal = by[("packages:malware", "evil-colors@1.4.4")]
    assert mal.severity.value == "CRITICAL" and "MAL-2025-1" in mal.evidence and "GHSA" not in mal.evidence
    assert by[("packages:malware", "requestz")].severity.value == "HIGH"   # range only
    conf = by[("packages:not-on-registry", "corp-utils")]
    assert conf.severity.value == "HIGH" and "confusion" in conf.title
    assert by[("packages:not-on-registry", "internal-billing-lib")].severity.value == "MEDIUM"
    # popular names and the .npmrc-routed private scope are never looked up
    lookups = [str(r.url) for r in seen if "querybatch" not in str(r.url) and "/vulns/" not in str(r.url)]
    assert not any("express" in u or "requests/" in u or "%40corp" in u or "@corp" in u for u in lookups)
    assert notes == []


def test_offline_env_skips_network(tmp_path, monkeypatch):
    monkeypatch.setenv("ARGUS_OFFLINE", "1")
    seen = []
    findings, notes = scan_packages(tmp_path, _repo(tmp_path), client=_client(seen))
    assert findings == [] and seen == [] and "ARGUS_OFFLINE" in notes[0]


def test_osv_outage_is_a_note_not_a_crash(tmp_path):
    def down(request):
        raise httpx.ConnectError("no route")
    findings, notes = scan_packages(tmp_path, _repo(tmp_path),
                                    client=httpx.Client(transport=httpx.MockTransport(down)))
    assert findings == [] and any("OSV couldn't be reached" in n for n in notes)


def test_check_package_verdicts():
    seen = []
    assert check_package("npm", "evil-colors", "1.4.4", client=_client(seen)).verdict == "malicious"
    assert check_package("pypi", "corp-utils", client=_client(seen)).verdict == "missing"
    assert check_package("npm", "brand-new-pkg", client=_client(seen)).verdict == "caution"
    look = check_package("pypi", "reqeusts", client=_client(seen))
    assert look.verdict == "caution" and look.typosquat_of == "requests"
    assert check_package("npm", "express", "4.18.2", client=_client(seen)).verdict == "ok"


def test_cli_check_exits_nonzero_for_malware(monkeypatch):
    from typer.testing import CliRunner

    import argus.scanner.packages as pk
    from argus.cli.main import app

    seen = []
    real = pk.check_package
    monkeypatch.setattr(pk, "check_package",
                        lambda eco, name, version=None: real(eco, name, version, client=_client(seen)))
    runner = CliRunner()
    bad = runner.invoke(app, ["check", "evil-colors@1.4.4"])
    assert bad.exit_code == 1 and "malware" in bad.output
    scoped = runner.invoke(app, ["check", "@corp/ui@2.0.0", "--json"])
    assert scoped.exit_code == 0 and '"name": "@corp/ui"' in scoped.output and '"version": "2.0.0"' in scoped.output
    assert runner.invoke(app, ["check", "corp-utils==1.2", "-e", "pypi"]).exit_code == 1
