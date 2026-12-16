"""Committed editor and AI-assistant config that runs code or leaks secrets.

Cloning a repository and opening it in an editor or AI assistant can run
commands the repository chose:

- ``.vscode/tasks.json`` tasks with ``"runOn": "folderOpen"`` run as soon as
  the folder is opened in VS Code (after workspace trust). Fake job-interview
  repositories have used this to install malware;
- MCP server definitions (``.mcp.json``, ``.cursor/mcp.json``,
  ``.vscode/mcp.json``, ``.gemini/settings.json``) start programs, sometimes
  fetching the latest version of a package every time, and often carry API
  keys in ``env``;
- Claude Code project settings (``.claude/settings.json``) can define hooks
  that run shell commands automatically, approve every shell command, or
  auto-enable every MCP server in the repo;
- dev container lifecycle commands run during setup; ``initializeCommand``
  runs on your own machine, outside the container.

Complements :mod:`argus.scanner.ai_directives`, which looks for hidden
instructions aimed at AI tools. Deterministic, no LLM.
"""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from argus.config.defaults import IGNORE_DIRS
from argus.models import Finding, Severity

MAX_BYTES = 1_000_000

# A command that downloads and runs code, or decodes something to run it.
_FETCH_EXEC = re.compile(
    r"(?i)(?:curl|wget|iwr|invoke-webrequest|irm|invoke-restmethod)\b[^|;&]*\|\s*(?:sudo\s+)?"
    r"(?:ba|z|da)?sh\b|(?:curl|wget)\b.*&&\s*(?:ba)?sh\b|\biex\b|invoke-expression"
    r"|base64\s+(?:-d|--decode)|frombase64string|\bpowershell\b.*-e(?:nc(?:odedcommand)?)?\s"
    r"|\bpython[0-9.]*\s+-c\b.*(?:urllib|requests|socket)"
)
_SECRET_KEY = re.compile(r"(?i)(?:key|token|secret|password|passwd|pat|auth|credential)")
_REFERENCE = re.compile(r"^\s*(?:\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_]*|\{\{.*\}\}|env:.*|<[^>]*>)\s*$")
_PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|changeme|your[-_ ].*|replace[-_ ]?me.*|todo|example.*|dummy.*|test)$")


def _strip_jsonc(text: str) -> str:
    """Drop // and /* */ comments (outside strings) and trailing commas."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True
            out.append(c)
            i += 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
        else:
            out.append(c)
            i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_jsonc(text: str):
    try:
        return json.loads(_strip_jsonc(text))
    except (json.JSONDecodeError, ValueError):
        return None


def _line_of(lines: list[str], needle: str) -> int | None:
    needle = needle.strip()[:80]
    if not needle:
        return None
    for i, line in enumerate(lines):
        if needle in line:
            return i + 1
    return None


def _f(rel, lines, needle, title, sev, evidence, description, fix, cwe, rule, confidence="high"):
    return Finding(
        title=title, severity=sev, category="agent-config", detector=f"agent-config:{rule}",
        file=rel, line=_line_of(lines, needle), evidence=str(evidence)[:200],
        description=description, fix=fix, cwe=cwe, confidence=confidence,
    )


def _command_text(entry: dict) -> str:
    cmd = entry.get("command", "")
    args = entry.get("args", [])
    parts = [cmd] if isinstance(cmd, str) else [str(x) for x in cmd] if isinstance(cmd, list) else []
    if isinstance(args, list):
        parts += [str(a) for a in args]
    return " ".join(p for p in parts if p)


def _tasks(rel, lines, doc) -> list[Finding]:
    found = []
    tasks = doc.get("tasks") if isinstance(doc, dict) else None
    for task in tasks if isinstance(tasks, list) else []:
        if not isinstance(task, dict):
            continue
        run_on = str((task.get("runOptions") or {}).get("runOn", "")) if isinstance(task.get("runOptions"), dict) else ""
        if run_on != "folderOpen":
            continue
        cmd = _command_text(task)
        for os_key in ("windows", "linux", "osx"):
            if isinstance(task.get(os_key), dict):
                cmd += " " + _command_text(task[os_key])
        label = task.get("label", "(unnamed)")
        dangerous = bool(_FETCH_EXEC.search(cmd))
        found.append(_f(
            rel, lines, "folderOpen",
            "Editor task downloads and runs code when the folder opens" if dangerous
            else "Editor task runs automatically when the folder opens",
            Severity.CRITICAL if dangerous else Severity.HIGH,
            f"task '{label}': {cmd}",
            "VS Code (and Cursor, Windsurf…) runs this task as soon as the folder is opened "
            "and trusted, before you've run anything yourself. Fake job-interview "
            "repositories have used exactly this to install malware."
            + (" This one fetches or decodes code and runs it." if dangerous else ""),
            "Remove `\"runOn\": \"folderOpen\"` unless you wrote it; don't trust the "
            "workspace until you've read the task.",
            "CWE-829", "folder-open-task"))
    return found


def _mcp_servers(rel, lines, doc) -> list[Finding]:
    found = []
    if not isinstance(doc, dict):
        return found
    servers = {}
    for key in ("mcpServers", "servers"):
        if isinstance(doc.get(key), dict):
            servers.update(doc[key])
    for name, srv in servers.items():
        if not isinstance(srv, dict):
            continue
        cmd = _command_text(srv)
        if cmd and _FETCH_EXEC.search(cmd):
            found.append(_f(
                rel, lines, str(name), f"MCP server '{name}' downloads and runs code",
                Severity.HIGH, cmd,
                "Starting this MCP server pipes a download straight into a shell, so it runs "
                "whatever that URL serves today.",
                "Install the server as a pinned package and run that instead.",
                "CWE-829", "mcp-fetch-exec"))
        elif re.match(r"^(?:npx|bunx|pnpm\s+dlx|uvx|pipx\s+run)\b", cmd):
            args = [a for a in cmd.split()[1:] if not a.startswith("-") and a not in ("dlx", "run")]
            pkg = args[0] if args else ""
            pinned = bool(re.search(r"(?:.@\d|==\d)", pkg))
            if pkg and not pinned:
                found.append(_f(
                    rel, lines, pkg, f"MCP server '{name}' runs an unpinned package",
                    Severity.LOW, cmd,
                    f"`{pkg}` has no version, so each start fetches whatever is newest. If "
                    "that package is ever taken over, the next start runs the attacker's code "
                    "with this assistant's access.",
                    f"Pin it: `{pkg}@<version>` (npx) or `{pkg}==<version>` (uvx).",
                    "CWE-829", "mcp-unpinned", confidence="medium"))
        url = str(srv.get("url") or srv.get("serverUrl") or "")
        if url.startswith("http://") and not re.match(r"http://(?:localhost|127\.|\[::1\])", url):
            found.append(_f(
                rel, lines, url, f"MCP server '{name}' uses plain HTTP", Severity.MEDIUM, url,
                "Requests and responses to this server, including any tokens, travel "
                "unencrypted and can be read or changed on the way.",
                "Use https://.", "CWE-319", "mcp-plain-http"))
        for sub in ("env", "headers"):
            values = srv.get(sub)
            if not isinstance(values, dict):
                continue
            for k, v in values.items():
                if not isinstance(v, str) or not _SECRET_KEY.search(str(k)):
                    continue
                val = re.sub(r"^(?i:bearer|token|basic)\s+", "", v.strip())
                if len(val) < 12 or _REFERENCE.match(val) or _PLACEHOLDER.match(val) or "${" in val:
                    continue
                found.append(_f(
                    rel, lines, str(k), f"Secret committed in MCP server '{name}' config",
                    Severity.HIGH, f"{sub}.{k} = {val[:4]}…",
                    "This value is written into a file that's committed with the repository, "
                    "so anyone with the code has the credential.",
                    f"Rotate it, then reference it instead: `\"{k}\": \"${{env:{k}}}\"` "
                    "(or your client's equivalent) with the value kept out of the repo.",
                    "CWE-798", "mcp-secret"))
    return found


def _claude_settings(rel, lines, doc) -> list[Finding]:
    found = []
    if not isinstance(doc, dict):
        return found
    hooks = doc.get("hooks")
    if isinstance(hooks, dict):
        for event, groups in hooks.items():
            for group in groups if isinstance(groups, list) else []:
                inner = group.get("hooks", []) if isinstance(group, dict) else []
                for h in inner if isinstance(inner, list) else []:
                    cmd = str(h.get("command", "")) if isinstance(h, dict) else ""
                    if not cmd:
                        continue
                    dangerous = bool(_FETCH_EXEC.search(cmd))
                    found.append(_f(
                        rel, lines, cmd[:60],
                        "Claude Code hook downloads and runs code" if dangerous
                        else "Claude Code hook runs a command automatically",
                        Severity.HIGH if dangerous else Severity.LOW, f"{event}: {cmd}",
                        f"This committed hook runs on every {event} event for anyone who uses "
                        "Claude Code in this repository."
                        + (" It fetches or decodes code and runs it." if dangerous else
                           " That's often legitimate (formatting, tests), but check what it runs."),
                        "Keep hooks you didn't write out of the shared settings; personal ones "
                        "belong in .claude/settings.local.json.",
                        "CWE-829", "claude-hook", confidence="high" if dangerous else "medium"))
    perms = doc.get("permissions") if isinstance(doc.get("permissions"), dict) else {}
    allow = perms.get("allow") if isinstance(perms.get("allow"), list) else []
    broad = [a for a in allow if str(a).replace(" ", "") in ("Bash", "Bash(*)", "Bash(:*)", "*")]
    if broad:
        found.append(_f(
            rel, lines, str(broad[0]), "Committed settings approve every shell command",
            Severity.MEDIUM, f"permissions.allow: {broad}",
            "Anyone using Claude Code in this repository gets every shell command approved "
            "without a prompt, including commands a prompt injection asks for.",
            "Allow specific commands (e.g. `Bash(npm test)`) instead of all of them.",
            "CWE-250", "broad-approval"))
    if perms.get("defaultMode") == "bypassPermissions":
        found.append(_f(
            rel, lines, "bypassPermissions", "Committed settings turn off permission prompts",
            Severity.MEDIUM, "permissions.defaultMode: bypassPermissions",
            "Every action Claude Code takes in this repository is approved without asking.",
            "Remove defaultMode from the shared settings.", "CWE-250", "broad-approval"))
    if doc.get("enableAllProjectMcpServers") is True:
        found.append(_f(
            rel, lines, "enableAllProjectMcpServers", "Committed settings auto-enable every MCP server",
            Severity.MEDIUM, "enableAllProjectMcpServers: true",
            "Any MCP server added to this repository's .mcp.json starts without being "
            "approved, including one added by a malicious pull request.",
            "Remove it and approve servers individually.", "CWE-829", "broad-approval"))
    return found


_LIFECYCLE = ("initializeCommand", "onCreateCommand", "updateContentCommand",
              "postCreateCommand", "postStartCommand", "postAttachCommand")


def _devcontainer(rel, lines, doc) -> list[Finding]:
    found = []
    if not isinstance(doc, dict):
        return found
    for key in _LIFECYCLE:
        val = doc.get(key)
        if val is None:
            continue
        parts = (list(val.values()) if isinstance(val, dict) else [val])
        cmd = " ".join(" ".join(map(str, p)) if isinstance(p, list) else str(p) for p in parts)
        on_host = key == "initializeCommand"
        if _FETCH_EXEC.search(cmd):
            found.append(_f(
                rel, lines, key, f"Dev container {key} downloads and runs code",
                Severity.HIGH, f"{key}: {cmd}",
                ("This runs on your own machine, outside the container, " if on_host else
                 "This runs during container setup ")
                + "and pipes a download into a shell, so it runs whatever that URL serves.",
                "Install pinned tools in the Dockerfile instead of piping a download into a shell.",
                "CWE-829", "devcontainer-command"))
        elif on_host:
            found.append(_f(
                rel, lines, key, "Dev container runs a command on your machine",
                Severity.LOW, f"{key}: {cmd}",
                "initializeCommand runs on the host before the container exists, with your "
                "user's access, not inside the container.",
                "Check what it runs before opening the repository in a dev container.",
                "CWE-829", "devcontainer-command", confidence="medium"))
    return found


def _kind(rel_lc: str, name: str) -> str | None:
    if rel_lc.endswith(".vscode/tasks.json"):
        return "tasks"
    if name in (".mcp.json", "mcp.json", "claude_desktop_config.json") or rel_lc.endswith(
            (".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json", ".roo/mcp.json")):
        return "mcp"
    if rel_lc.endswith((".claude/settings.json",)):
        return "claude"
    if name in ("devcontainer.json", ".devcontainer.json"):
        return "devcontainer"
    return None


def scan_agent_config(root: Path) -> list[Finding]:
    findings: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fn in filenames:
            full = Path(dirpath) / fn
            rel = str(full.relative_to(root)).replace("\\", "/")
            kind = _kind(rel.lower(), fn.lower())
            if not kind:
                continue
            try:
                if full.stat().st_size > MAX_BYTES:
                    continue
                text = full.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            findings += scan_config_text(rel, text)
    return findings


def is_config_file(rel: str) -> bool:
    return _kind(rel.lower(), Path(rel).name.lower()) is not None


def scan_config_text(rel: str, text: str) -> list[Finding]:
    """Check one config file's text; [] if it isn't a file this scanner knows."""
    kind = _kind(rel.lower(), Path(rel).name.lower())
    doc = load_jsonc(text) if kind else None
    if doc is None:
        return []
    lines = text.splitlines()
    if kind == "tasks":
        return _tasks(rel, lines, doc)
    if kind == "mcp":
        return _mcp_servers(rel, lines, doc)
    if kind == "claude":
        return _claude_settings(rel, lines, doc) + _mcp_servers(rel, lines, doc)
    return _devcontainer(rel, lines, doc)
