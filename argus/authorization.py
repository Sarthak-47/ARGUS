"""Explicit, logged authorization before Phase 2 (active attack) runs.

SECURITY.md says "only run Argus against systems you own or are explicitly
authorized to test" — until now that was purely an honor-system statement,
nothing in the code actually required it. This makes it a real gate: an
interactive y/N confirmation by default, or an explicit
``--yes-i-am-authorized`` flag for CI/non-interactive use, with every
confirmation appended to a local, persistent audit log (who, what target,
when) — not a config value that gets set once and silently forgotten.

Deliberately does not gate Phase 1 (static analysis never touches the
target) or ``argus demo`` (attacks a bundled local target, not something a
user could plausibly lack authorization for).
"""

from __future__ import annotations

import getpass
import json
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

from argus.config.settings import config_dir

# Loopback is always the operator's own machine — a dev server they started.
_LOOPBACK = {"localhost", "127.0.0.1", "::1", "[::1]"}


def authorization_log_path() -> Path:
    return config_dir() / "authorizations.jsonl"


def record_authorization(target: str) -> None:
    entry = {
        "target": target,
        "operator": getpass.getuser(),
        "hostname": socket.gethostname(),
        "timestamp": time.time(),
    }
    path = authorization_log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


def confirm_authorization(target: str, *, assume_yes: bool) -> bool:
    """Whether the operator has confirmed authorization to attack `target`.

    ``assume_yes`` (``--yes-i-am-authorized``) skips the prompt but still
    writes the audit record — it's an explicit assertion, not a bypass of
    the logging. With no flag and no interactive terminal (CI, a piped
    invocation), this refuses rather than silently attacking: the whole
    point is that Phase 2 can no longer run unattended without someone
    having deliberately set the flag.
    """
    if assume_yes:
        record_authorization(target)
        return True
    if not sys.stdin.isatty():
        return False
    prompt = (
        f"\nArgus is about to actively attack {target!r}.\n"
        "Only proceed if you own this system or are explicitly authorized to test it.\n"
        "Type 'yes' to confirm and continue: "
    )
    try:
        answer = input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    if answer == "yes":
        record_authorization(target)
        return True
    return False


def target_host(url: str) -> str:
    """Lower-cased host of ``url`` (scheme optional), without the port."""
    raw = url.strip()
    if "://" not in raw:
        raw = "http://" + raw
    return (urlsplit(raw).hostname or "").lower()


def preauthorized(url: str, allowed_hosts: list[str]) -> bool:
    """Whether a human has authorized attacking ``url`` ahead of time.

    For callers with no person at a prompt to ask — the MCP tool an AI
    assistant calls. The assistant's own say-so can't count (a prompt
    injection in whatever it's reading could supply it), so authorization
    has to come from config the user wrote: ``[attack].authorized_hosts``.
    Loopback is always allowed. An entry of ``"*.example.com"`` covers
    subdomains of example.com, not example.com itself.
    """
    host = target_host(url)
    if not host:
        return False
    if host in _LOOPBACK:
        return True
    for entry in allowed_hosts:
        e = entry.strip().lower()
        if not e:
            continue
        if e.startswith("*.") and host.endswith(e[1:]):
            return True
        if host == e:
            return True
    return False
