"""Filesystem permission checks: wildcard scopes, write grants, allowlist gaps."""

import fnmatch

from ..common import globish_match, wildcard_path_scope
from ..models import Finding, HIGH, LOW, MEDIUM


def scan(servers, findings):
    for server in servers:
        _scan_entry(server, findings, server.config_file)
        for tool in server.tools:
            _scan_entry(tool, findings, tool.config_file or server.config_file)


def _scan_entry(entry, findings, config_file):
    label = type(entry).__name__.lower()

    # ---- CFS001: wildcard filesystem scopes ------------------------------
    seen_wildcards = set()
    for scope in entry.scopes:
        if wildcard_path_scope(scope):
            seen_wildcards.add(scope.strip())
    for path in list(entry.read_paths) + list(entry.write_paths):
        if wildcard_path_scope(path):
            seen_wildcards.add(path.strip())
    for source in list(entry.args) + [str(v) for v in entry.env.values()]:
        if wildcard_path_scope(str(source)):
            seen_wildcards.add(str(source).strip())
    for target in sorted(seen_wildcards):
        findings.append(Finding(
            rule_id="CFS001",
            severity=HIGH,
            title="Wildcard filesystem scope",
            file=config_file,
            path=entry.locator,
            detail=f"{label} scope '{target}' reaches every file the pattern can match",
            explanation=(
                "This scope uses a wildcard, so it can touch every file the pattern "
                "reaches — not just the folders it actually needs. If this server has "
                "a bug or gets talked into misbehaving, your whole disk is in play."),
            fix=(
                "Replace the wildcard with the narrowest real path, e.g. point this "
                "scope at the one or two folders the tool truly needs."),
        ))

    # ---- CFS002: write target not covered by the allowlist ----------------
    allow = entry.allow_paths
    for wpath in entry.write_paths:
        if allow and not any(globish_match(wpath, pat) for pat in allow):
            findings.append(Finding(
                rule_id="CFS002",
                severity=HIGH,
                title="Writable path outside the allowlist",
                file=config_file,
                path=entry.locator,
                detail=f"write target '{wpath}' is not covered by {allow}",
                explanation=(
                    "This tool can write to a path the allowlist does not cover. The "
                    "allowlist is your safety fence; a writable path outside it means "
                    "the fence has a gate nobody locked."),
                fix=(
                    "Either add this path to the allowlist on purpose, or remove the "
                    f"write grant for '{wpath}'."),
            ))

    # ---- CFS003: writes allowed with no allowlist at all ------------------
    if not allow and entry.write_paths:
        findings.append(Finding(
            rule_id="CFS003",
            severity=MEDIUM,
            title="Writable path with no allowlist guarding it",
            file=config_file,
            path=entry.locator,
            detail=f"write targets {entry.write_paths} have no allowlist",
            explanation=(
                "This server can write files without an allowlist saying where writes "
                "are OK. Fine for a scratch tool; risky for anything touching real files."),
            fix=(
                "Add an 'allowlist' (or permissions.allow) entry listing exactly where "
                "writes should be permitted."),
        ))

    # ---- CFS005: root / home scope ----------------------------------------
    glanceable = list(entry.read_paths) + list(entry.write_paths) + [
        str(a) for a in getattr(entry, "args", []) if str(a).startswith(("/", "~"))]
    for path in glanceable:
        if path.strip() in ("/", "~", "//"):
            findings.append(Finding(
                rule_id="CFS005",
                severity=LOW,
                title="Scope covers the whole filesystem root",
                file=config_file,
                path=entry.locator,
                detail=f"scope '{path.strip()}' means 'everywhere'",
                explanation=(
                    "A scope of '/' or '~' is the same as saying 'the whole computer'. "
                    "Sometimes that is the point (a search tool) — usually it is an accident."),
                fix="List the specific folders the tool needs instead of the root.",
            ))
            break
