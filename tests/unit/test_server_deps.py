"""Known holes in PHP, Java and Ruby packages."""

from __future__ import annotations

import json

import httpx
import pytest

from argus.layers import layer_of
from argus.models import Severity
from argus.scanner.server_deps import (
    _parts,
    audit_server_packages,
    collect,
    composer_lock,
    gemfile_lock,
    gradle,
    gradle_lockfile,
    pom,
    version_catalog,
)

GEMS = """GEM
  remote: https://rubygems.org/
  specs:
    nokogiri (1.6.8-x86_64-linux)
      mini_portile2 (~> 2.1)
    rack (1.6.4)

PLATFORMS
  ruby

DEPENDENCIES
  nokogiri (~> 1.6)
"""
POM = """<?xml version="1.0"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>2.6.3</version></parent>
  <properties><fastjson.version>1.2.24</fastjson.version></properties>
  <dependencies>
    <dependency><groupId>com.alibaba</groupId><artifactId>fastjson</artifactId><version>${fastjson.version}</version></dependency>
    <dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>
    <dependency><groupId>junit</groupId><artifactId>junit</artifactId><version>4.12</version><scope>test</scope></dependency>
    <dependency><groupId>a</groupId><artifactId>b</artifactId></dependency>
  </dependencies>
</project>
"""


def named(packages) -> dict[str, str]:
    return {p.name: p.version for p in packages}


def test_reading_each_kind_of_list():
    lock = json.dumps({"packages": [{"name": "Laravel/Framework", "version": "v8.0.0"}, {"name": "a/b", "version": "dev-main"}],
                       "packages-dev": [{"name": "phpunit/phpunit", "version": "9.0"}]})
    php = composer_lock("composer.lock", lock, '{"require": {"laravel/framework": "^8"}}')
    assert [(p.name, p.version, p.dev, p.direct) for p in php] == [
        ("laravel/framework", "8.0.0", False, True), ("phpunit/phpunit", "9.0", True, False)]
    assert [(p.name, p.version, p.line, p.direct) for p in gemfile_lock("Gemfile.lock", GEMS)] == [
        ("nokogiri", "1.6.8", 4, True), ("rack", "1.6.4", 6, False)]
    java, unknown = pom("pom.xml", POM)
    assert named(java) == {"org.springframework.boot:spring-boot": "2.6.3", "com.alibaba:fastjson": "1.2.24", "junit:junit": "4.12"}
    assert unknown == 1 and [p.dev for p in java] == [False, False, True]
    assert named(gradle("build.gradle", "def v = '2.0'\ndependencies {\n  implementation \"a.b:c:$v\"\n  testImplementation('d:e:1.1')\n}\n"
                        "plugins { id 'org.springframework.boot' version '3.0.1' }")) == {
        "a.b:c": "2.0", "d:e": "1.1", "org.springframework.boot:spring-boot": "3.0.1"}
    assert named(gradle_lockfile("gradle.lockfile", "# x\na.b:c:1.0=compileClasspath,runtimeClasspath\nempty=\n")) == {"a.b:c": "1.0"}
    assert named(version_catalog("libs.versions.toml", '[versions]\nx = "1.2"\n[libraries]\nq = { module = "a:q", version.ref = "x" }\nr = "a:r:3"\n')) == {
        "a:q": "1.2", "a:r": "3"}


def test_a_pom_that_defines_entities_is_not_read():
    assert pom("pom.xml", '<!DOCTYPE a [<!ENTITY b "c">]>' + POM.split("?>")[1]) == ([], 0)


@pytest.mark.parametrize("older, newer", [("1.9", "1.10"), ("2.0.0-beta1", "2.0.0"), ("1.2.3", "1.2.3.1"), ("5.3.0", "5.3.1.RELEASE")])
def test_versions_sort_by_value(older, newer):
    assert _parts(older) < _parts(newer)


def osv(fail: bool = False):
    sent = []

    def answer(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        sent.append(body)
        if fail:
            return httpx.Response(503)
        if "queries" in body:
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "x"}]} if q["package"]["name"] == "rack" else {} for q in body["queries"]]})
        hole = {"id": "GHSA-1", "aliases": ["CVE-2020-1"], "summary": "Files leak.", "database_specific": {"severity": "HIGH"},
                "affected": [{"package": {"name": "rack"}, "ranges": [{"type": "ECOSYSTEM", "events": [
                    {"introduced": "0"}, {"fixed": "1.6.0"}, {"introduced": "1.6.1"}, {"fixed": "1.6.12"}, {"introduced": "2.0"}, {"fixed": "2.0.8"}]}]}]}
        return httpx.Response(200, json={"vulns": [hole, {**hole, "id": "GHSA-2", "withdrawn": "2021"}]})

    return httpx.Client(transport=httpx.MockTransport(answer)), sent


def test_audit(tmp_path, monkeypatch):
    monkeypatch.delenv("ARGUS_OFFLINE")
    (tmp_path / "Gemfile.lock").write_text(GEMS, encoding="utf-8")
    client, sent = osv()
    found, notes = audit_server_packages(tmp_path, client)
    assert notes == []
    (f,) = found
    assert (f.severity, f.file, f.line, f.metadata["fixed"]) == (Severity.HIGH, "Gemfile.lock", 6, "1.6.12")
    assert "CVE-2020-1" in f.evidence and "1.6.12" in f.fix and "a known hole: Files leak." in f.description
    assert set(str(sent)) and "tmp" not in str(sent) and "Gemfile" not in str(sent)  # names and versions only


def test_no_answer_is_a_note(tmp_path, monkeypatch):
    (tmp_path / "Gemfile.lock").write_text(GEMS, encoding="utf-8")
    assert "ARGUS_OFFLINE" in audit_server_packages(tmp_path)[1][0]
    monkeypatch.delenv("ARGUS_OFFLINE")
    found, notes = audit_server_packages(tmp_path, osv(fail=True)[0])
    assert found == [] and "couldn't be reached" in notes[0]


def test_a_missing_lock_file_is_said(tmp_path):
    (tmp_path / "composer.json").write_text('{"require": {"laravel/framework": "^8"}}', encoding="utf-8")
    assert "no composer.lock" in collect(tmp_path)[1][0]


def test_these_belong_to_the_dependencies_layer(tmp_path, monkeypatch):
    monkeypatch.delenv("ARGUS_OFFLINE")
    (tmp_path / "Gemfile.lock").write_text(GEMS, encoding="utf-8")
    (f,) = audit_server_packages(tmp_path, osv()[0])[0]
    f.file = "lib/some/pom.properties"
    assert layer_of(f) == "deps"
