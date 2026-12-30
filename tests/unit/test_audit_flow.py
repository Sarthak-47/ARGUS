"""A full audit end to end against the bundled demo app: both halves end up in
one report, proven attacks are traced to the code, and the desktop app's event
stream says what each agent did."""

from __future__ import annotations

import json

import pytest
import typer

from argus.demo.target import SAMPLE_FILES, DemoServer
from argus.pipeline import _EVENT_SENTINEL, run_attack, run_audit
from argus.state import load_history, load_previous_result, load_result


@pytest.fixture
def audited(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ARGUS_EVENT_STREAM", "1")
    monkeypatch.setattr("argus.llm.provider.get_provider", lambda *a, **k: None)
    repo = tmp_path / "shop"
    repo.mkdir()
    for name, content in SAMPLE_FILES.items():
        (repo / name).write_text(content, encoding="utf-8")
    with DemoServer() as server:
        run_audit(str(repo), url=server.url, agents="injector,graphqlagent",
                  assume_authorized=True, depth="quick")
    lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.startswith(_EVENT_SENTINEL)]
    return str(repo), [json.loads(ln[len(_EVENT_SENTINEL):]) for ln in lines]


def test_audit_report_covers_both_halves(audited):
    repo, _ = audited
    result = load_result()
    assert (result.target, result.phase) == (repo, "audit")
    assert any(f.file for f in result.findings)
    sqli = next(f for f in result.findings if f.detector.startswith("injector") and f.confirmed)
    assert sqli.metadata["source"]["file"] == "app.py"
    # The code finding it proves points back at it, by an id that survives a reload.
    proven = [f for f in result.findings if f.metadata.get("proven_by") == sqli.id]
    assert len(proven) == 1
    assert [f.id for f in load_result().findings] == [f.id for f in result.findings]
    layers = {x["id"]: x for x in result.to_dict()["layers"]}
    assert layers["app"]["reached"] and layers["source"]["reached"]
    assert not layers["deps"]["reached"]


def test_audit_is_one_history_entry_and_never_compares_with_itself(audited):
    assert [e["phase"] for e in load_history()] == ["audit"]
    assert load_previous_result() is None


def test_events_describe_each_agent(audited):
    _, events = audited
    kinds = [e.get("kind") for e in events]
    assert kinds.index("layers") < kinds.index("stage") < kinds.index("attack") < kinds.index("plan")
    plan = next(e for e in events if e.get("kind") == "plan")["agents"]
    assert plan == ["ReconBot", "Injector", "GraphQLAgent"]
    done = [e for e in events if e.get("kind") == "agent-finish"]
    assert [e["agent"] for e in done] == plan
    # Requests are each agent's own, not the running total.
    saved = load_result().agents
    assert [a["requests"] for a in saved] == [e["requests"] for e in done]
    assert saved[2]["requests"] < saved[1]["requests"]
    hit = next(e for e in events if e.get("kind") == "finding" and e["confirmed"])
    assert hit["agent"] == "Injector"
    assert hit["reach"] == "source"


@pytest.mark.parametrize("url", ["https://github.com/user/repo", "https://www.gitlab.com/a/b"])
def test_a_code_host_is_never_attacked(url, capsys):
    # The form people paste. It isn't an app to send attack traffic at.
    for kwargs in ({"target": url}, {"url": url}):
        with pytest.raises(typer.Exit):
            run_attack(assume_authorized=True, **kwargs)
        assert "git remote" in capsys.readouterr().out.lower()
