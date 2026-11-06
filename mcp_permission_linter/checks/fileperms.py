"""File-permission checks: flag config files that are world-readable/writable."""

import os
import stat

from ..loader import iter_candidates
from ..models import Finding, HIGH, MEDIUM


def scan(paths, findings):
    seen = set()
    for target in iter_candidates(paths):
        if target in seen:
            continue
        seen.add(target)
        try:
            mode = stat.S_IMODE(os.stat(target).st_mode)
        except OSError:
            continue
        fname = os.path.basename(target).lower()
        is_config = fname.endswith(".json") or fname == ".mcp.json" or fname.endswith((".yaml", ".yml"))
        if not is_config:
            continue
        if mode & stat.S_IWOTH:
            findings.append(Finding(
                rule_id="CPERM002",
                severity=HIGH,
                title="Config file is world-writable",
                file=target,
                path=target,
                detail=f"permissions {oct(mode)} — anyone can edit this config",
                explanation=(
                    "Every user (and every program) on this machine can silently change "
                    "this config. Someone could swap an MCP server for a malicious one "
                    "and you would never notice from inside the app."),
                fix=f"Run: chmod o-w '{target}' — ideally restrict it to your user only.",
            ))
        elif mode & stat.S_IROTH:
            findings.append(Finding(
                rule_id="CPERM001",
                severity=MEDIUM,
                title="Config file is world-readable",
                file=target,
                path=target,
                detail=f"permissions {oct(mode)} — anyone can read this config",
                explanation=(
                    "Every user on this machine can read this config. MCP configs often "
                    "hold env values and paths, so a stranger-readable file is an easy "
                    "way to leak details you did not mean to share."),
                fix=f"Run: chmod o-r '{target}' (or tighter) to keep it private.",
            ))
