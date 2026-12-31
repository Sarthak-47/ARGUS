"""Which part of a project a finding sits in, and how far an attack got.

A target is a stack of places a weakness can sit: the running app that the world
can touch, the source code behind it, the packages and model files that code
loads, then the container, pipeline and editor setup around it. Every finding
belongs to exactly one of them, and a scan only reports the places the target
really has.

The running app and the source code are next to each other on purpose. That is
the one path Argus can prove an attack took, so nothing is ever drawn as broken
through that was only read.

``layer_of`` reads the place from the detector and file path, so results saved
by older versions work too. ``reach_of`` is deliberately strict: a proven attack
counts as having reached the source code only when Argus traced it to a line
(see :mod:`argus.trace`). Otherwise it stops at the running app.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import TYPE_CHECKING

from argus.config.defaults import DEPENDENCY_MANIFESTS, IGNORE_DIRS

if TYPE_CHECKING:  # pragma: no cover
    from argus.models import Finding, ScanResult

# From what anyone can reach down to what only the team touches.
LAYERS: tuple[tuple[str, str, str], ...] = (
    ("app", "Running app", "address"),
    ("source", "Source code", "code file"),
    ("deps", "Dependencies", "package"),
    ("models", "AI models", "model file"),
    ("container", "Container", "container file"),
    ("pipeline", "Pipeline", "workflow file"),
    ("tools", "Editor and AI setup", "config file"),
)
LAYER_IDS = tuple(layer[0] for layer in LAYERS)
LAYER_NAMES = {layer[0]: layer[1] for layer in LAYERS}
LAYER_UNITS = {layer[0]: layer[2] for layer in LAYERS}

# Detector id (the part before any ":") -> layer. The attack agents are listed
# by name because their findings describe the live app, not a file.
_DETECTOR_LAYER = {
    **dict.fromkeys((
        "reconbot", "crawlerbot", "injector", "sstiprober", "authbreaker", "idorhunter",
        "authztester", "xsshunter", "domxss", "ssrfprober", "headerpoker", "csrfhunter",
        "fileattacker", "fuzzer", "racecondition", "graphqlagent", "websocketagent",
        "mcpsecurity", "promptinjection", "businesslogic", "dataexposure", "chain",
    ), "app"),
    "iac": "container", "trivy-image": "container",
    "cicd": "pipeline", "zizmor": "pipeline",
    "agent-config": "tools",
    "npm-audit": "deps", "pip-audit": "deps", "supplychain": "deps",
    "packages": "deps", "license": "deps", "osv": "deps",
    "model-files": "models",
}

_MANIFESTS = {name.lower() for name in DEPENDENCY_MANIFESTS}
_AI_DIRS = (".claude/", ".cursor/", ".vscode/", ".gemini/", ".roo/", ".devcontainer/", ".windsurf/")


def place_of(rel: str) -> str:
    """The layer a file belongs to, from its path alone."""
    from argus.scanner.agent_config import is_config_file
    from argus.scanner.ai_directives import _AI_RULE_FILES
    from argus.scanner.iac import _COMPOSE_NAMES
    from argus.scanner.model_files import MODEL_SUFFIXES

    rel = rel.replace("\\", "/")
    low = rel.lower()
    name = low.rsplit("/", 1)[-1]
    if name == "dockerfile" or name.startswith("dockerfile.") or name in _COMPOSE_NAMES:
        return "container"
    if ".github/workflows/" in f"/{low}" or name in ("action.yml", "action.yaml"):
        return "pipeline"
    if is_config_file(rel) or name in _AI_RULE_FILES or any(f"/{d}" in f"/{low}" for d in _AI_DIRS):
        return "tools"
    if name in _MANIFESTS:
        return "deps"
    if os.path.splitext(name)[1] in MODEL_SUFFIXES:
        return "models"
    return "source"


def layer_of(finding: Finding) -> str:
    """The one layer a finding belongs to."""
    head = (finding.detector or "").lower().split(":")[0]
    layer = _DETECTOR_LAYER.get(head)
    if layer:
        return layer
    # Rules, secrets, AI-directed text and LLM review can hit any file: a secret
    # in a Dockerfile is a container problem, not a source-code one.
    if finding.file:
        return place_of(finding.file)
    return "app" if finding.endpoint else "source"


def source_of(finding: Finding) -> dict | None:
    """The line of code a live finding was traced to, or None."""
    src = (finding.metadata or {}).get("source")
    return src if isinstance(src, dict) and src.get("file") else None


def reach_of(finding: Finding) -> str | None:
    """The deepest layer a *proven* attack got to; None if nothing was proven.

    A finding that only came from reading files was never attacked, so it has
    no reach however severe it is.
    """
    if not finding.confirmed or layer_of(finding) != "app":
        return None
    return "source" if source_of(finding) else "app"


def worth_checking(finding: Finding) -> bool:
    """A suspicion rather than a known problem: something a person should look at.

    Either an attack that saw a sign of a hole but didn't get in, or a check that
    says itself it can't be sure. Anything an attack proved is never one.
    """
    if finding.confirmed or (finding.metadata or {}).get("proven_by"):
        return False
    return finding.confidence == "low" or layer_of(finding) == "app"


def survey(root: Path) -> dict[str, int]:
    """How many files of each kind the target has (dependencies are counted by
    package elsewhere, so they come back as a manifest count here)."""
    from argus.config.defaults import LANGUAGE_BY_EXT

    counts = dict.fromkeys(LAYER_IDS, 0)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fn in filenames:
            rel = str((Path(dirpath) / fn).relative_to(root)).replace("\\", "/")
            place = place_of(rel)
            if place == "source" and Path(fn).suffix.lower() not in LANGUAGE_BY_EXT:
                continue
            counts[place] += 1
    return counts


def coverage(counts: dict[str, int], packages: int = 0) -> list[dict]:
    """The layers this target has, top down, with how much of each was read."""
    out = []
    for lid, name, unit in LAYERS:
        n = counts.get(lid, 0)
        if lid == "deps" and n:
            # Manifests decide whether the layer exists; packages say how big it is.
            out.append({"id": lid, "name": name, "count": packages or n,
                        "unit": unit if packages else "package list"})
        elif n:
            out.append({"id": lid, "name": name, "count": n, "unit": unit})
    return out


def layers_for(result: ScanResult) -> list[dict]:
    """The layers to show for a result, including ones saved before layers were
    recorded (those are worked out from the findings and the codebase map)."""
    layers = {layer["id"]: dict(layer) for layer in result.layers if layer.get("id") in LAYER_NAMES}
    if not layers:
        cmap = result.codebase_map
        if cmap and cmap.file_count:
            layers["source"] = {"id": "source", "name": LAYER_NAMES["source"],
                                "count": cmap.file_count, "unit": LAYER_UNITS["source"]}
        if cmap and cmap.dependency_manifests:
            layers["deps"] = coverage({"deps": len(cmap.dependency_manifests)},
                                      len(result.sbom_components))[0]
        if result.phase in ("attack", "audit"):
            layers["app"] = {"id": "app", "name": LAYER_NAMES["app"], "count": 0,
                             "unit": LAYER_UNITS["app"]}
    for f in result.findings:  # never lose a finding because its layer wasn't listed
        lid = layer_of(f)
        _ensure(layers, lid)
        if reach_of(f) == "source":
            _ensure(layers, "source")
    reaches = {reach_of(f) for f in result.findings} - {None}
    if reaches:
        reaches.add("app")  # nothing gets to the source without going through the app
    out = [layers[lid] for lid in LAYER_IDS if lid in layers]
    for layer in out:
        layer["findings"] = sum(1 for f in result.findings if layer_of(f) == layer["id"])
        layer["reached"] = layer["id"] in reaches
    return out


def _ensure(layers: dict[str, dict], lid: str) -> None:
    layers.setdefault(lid, {"id": lid, "name": LAYER_NAMES[lid], "count": 0,
                            "unit": LAYER_UNITS[lid]})
