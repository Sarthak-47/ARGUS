"""Which part of a project a finding sits in, and how far a proven attack got."""

from __future__ import annotations

import pytest

from argus.agents.base import BaseAgent
from argus.layers import (
    LAYER_IDS, _DETECTOR_LAYER, coverage, layer_of, layers_for, place_of, reach_of, survey,
)
from argus.llm.orchestrator import AGENT_REGISTRY
from argus.models import CodebaseMap, Finding, ScanResult, Severity


def _f(detector="rule:x", **kw) -> Finding:
    return Finding(title=kw.pop("title", "t"), severity=Severity.HIGH, detector=detector, **kw)


@pytest.mark.parametrize("path,layer", [
    ("Dockerfile", "container"), ("svc/Dockerfile.prod", "container"), ("docker-compose.yml", "container"),
    (".github/workflows/ci.yml", "pipeline"), ("tools/x/action.yml", "pipeline"),
    (".vscode/tasks.json", "tools"), (".claude/settings.json", "tools"), ("AGENTS.md", "tools"),
    ("web/package.json", "deps"), ("requirements.txt", "deps"), ("Cargo.toml", "deps"),
    ("models/a.pkl", "models"), ("app/main.py", "source"), ("src\\win\\path.ts", "source"),
])
def test_place_of(path, layer):
    assert place_of(path) == layer


def test_a_generic_check_lands_where_the_file_is():
    # A secret in a workflow is a pipeline problem, not a source-code one.
    assert layer_of(_f("secrets", file=".github/workflows/deploy.yml")) == "pipeline"
    assert layer_of(_f("secrets", file="app/settings.py")) == "source"
    assert layer_of(_f("ai-directives", file=".cursorrules")) == "tools"


def test_every_attack_agent_maps_to_the_running_app():
    for key, cls in AGENT_REGISTRY.items():
        assert issubclass(cls, BaseAgent)
        assert _DETECTOR_LAYER.get(key) == "app", key
    assert set(_DETECTOR_LAYER.values()) <= set(LAYER_IDS)


def test_reach_is_only_for_proven_attacks():
    assert reach_of(_f("rule:sqli", file="a.py", confirmed=True)) is None      # read, not attacked
    assert reach_of(_f("injector:sqli", endpoint="GET /x")) is None            # not proven
    proven = _f("injector:sqli", endpoint="GET /x", confirmed=True)
    assert reach_of(proven) == "app"
    proven.metadata["source"] = {"file": "a.py", "line": 3}
    assert reach_of(proven) == "source"


def test_survey_lists_only_what_the_target_has(tmp_path):
    (tmp_path / "app.py").write_text("x=1\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("hi", encoding="utf-8")
    (tmp_path / "Dockerfile").write_text("FROM x:1\n", encoding="utf-8")
    counts = survey(tmp_path)
    assert (counts["source"], counts["container"], counts["pipeline"]) == (1, 1, 0)
    assert [x["id"] for x in coverage(counts)] == ["source", "container"]


def test_dependencies_are_sized_by_package():
    layer = coverage({"deps": 1}, packages=42)[0]
    assert (layer["count"], layer["unit"]) == (42, "package")
    assert coverage({"deps": 1})[0]["unit"] == "package list"


def test_old_reports_still_get_layers():
    # Saved before layers existed: worked out from the map and the findings.
    r = ScanResult(target="t", phase="scan", codebase_map=CodebaseMap(
        root="", file_count=9, dependency_manifests=["package.json"]))
    r.add(_f("cicd:x", file=".github/workflows/ci.yml"))
    layers = {x["id"]: x for x in layers_for(r)}
    assert list(layers) == ["source", "deps", "pipeline"]
    assert layers["source"]["count"] == 9
    assert layers["pipeline"]["findings"] == 1
    assert not any(x["reached"] for x in layers.values())


def test_a_traced_attack_marks_both_layers_reached():
    r = ScanResult(target="t", phase="attack")
    r.add(_f("injector:sqli", endpoint="GET /x", confirmed=True,
             metadata={"source": {"file": "a.py", "line": 3}}))
    assert {x["id"]: x["reached"] for x in layers_for(r)} == {"app": True, "source": True}
    d = r.to_dict()
    assert d["findings"][0]["layer"] == "app"
    assert d["findings"][0]["reach"] == "source"
