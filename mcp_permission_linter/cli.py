"""CLI entry point: scan paths, rank findings, print a human report or JSON."""

import argparse
import json
import sys

from . import __version__
from .checks import run_checks
from .loader import collect_servers_and_tools
from .models import Server, CRITICAL, HIGH, INFO, LOW, MEDIUM, SEVERITY_LABEL, sort_key

THRESHOLD_HELP = """\
minimum severity to report: critical, high, medium, low, info"""

USAGE_EXAMPLE = """\
examples:
  mcp-permission-linter ~/.claude.directory
  mcp-permission-linter mcp_config.json tool_manifest.json
  mcp-permission-linter . --min-severity medium --json
"""


def build_parser():
    parser = argparse.ArgumentParser(
        prog="mcp-permission-linter",
        description=(
            "Audit MCP server configs and tool manifests for over-permission: "
            "wildcard filesystem scopes, writes outside allowlists, network access "
            "hidden in stdio servers, credential-shaped env vars, and world-readable "
            "config files. Prints a severity-ranked fix list with plain-English "
            "explanations. No data leaves your machine."),
        epilog=USAGE_EXAMPLE,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("paths", nargs="+", metavar="PATH",
                        help="config files or directories to scan")
    parser.add_argument("--json", action="store_true", dest="as_json",
                        help="emit machine-readable JSON instead of text")
    parser.add_argument("--min-severity", default="info", choices=[INFO, LOW, MEDIUM, HIGH, CRITICAL],
                        help=THRESHOLD_HELP)
    parser.add_argument("--fail-on", default="medium", choices=[INFO, LOW, MEDIUM, HIGH, CRITICAL],
                        help="exit with code 1 when findings reach this severity or higher")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def _reportable(findings, min_severity):
    floor = sort_key(min_severity)
    return [f for f in findings if sort_key(f.severity) <= floor]


def _should_fail(findings, fail_on):
    floor = sort_key(fail_on)
    return any(sort_key(f.severity) <= floor for f in findings)


def format_report(findings, errors, min_severity):
    lines = []
    reportable = _reportable(findings, min_severity)
    if not reportable and not errors:
        lines.append("OK: no permission problems found. Your setup looks tight.")
        return "\n".join(lines)

    if errors:
        lines.append("Could not scan (errors):")
        for fpath, message in errors:
            lines.append(f"  - {fpath}: {message}")
        lines.append("")

    if not reportable:
        return "\n".join(lines)

    counts = {}
    for f in reportable:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: sort_key(kv[0]))
    summary = ", ".join(f"{SEVERITY_LABEL[s]}={n}" for s, n in ranked)
    lines.append(f"Findings ({len(reportable)}): {summary}")
    lines.append("")

    current = None
    for f in sorted(reportable, key=lambda x: (sort_key(x.severity), x.file, x.path, x.rule_id)):
        if f.severity != current:
            current = f.severity
            lines.append(f"== {SEVERITY_LABEL[current]} ==")
        lines.append(f"[{f.rule_id}] {f.title}")
        lines.append(f"  where:   {f.file} :: {f.path}")
        lines.append(f"  what:    {f.detail}")
        lines.append(f"  plain English: {f.explanation}")
        lines.append(f"  fix:     {f.fix}")
        lines.append("")

    lines.append("Ranked fix list (top first):")
    for i, f in enumerate(sorted(reportable, key=lambda x: (sort_key(x.severity), x.rule_id)), 1):
        lines.append(f"  {i}. {SEVERITY_LABEL[f.severity]} — {f.fix}")
    return "\n".join(lines)


def format_json(findings, errors, min_severity):
    reportable = _reportable(findings, min_severity)
    reportable.sort(key=lambda x: (sort_key(x.severity), x.file, x.path, x.rule_id))
    return json.dumps({
        "summary": {
            "total": len(reportable),
            "by_severity": {SEVERITY_LABEL[s]: sum(
                1 for f in reportable if f.severity == s)
                for s in [CRITICAL, HIGH, MEDIUM, LOW, INFO]
                if any(f.severity == s for f in reportable)},
        },
        "errors": [{"file": p, "message": m} for p, m in errors],
        "findings": [f.to_dict() for f in reportable],
    }, indent=2)


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        servers, tools, errors = collect_servers_and_tools(args.paths)
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    # Standalone tool manifests act as their own permission entries.
    server_like = list(servers)
    for tool in tools:
        server_like.append(Server(
            name=tool.name, config_file=tool.config_file, locator=tool.locator,
            tools=[tool]))

    findings = run_checks(server_like, args.paths)
    findings.sort(key=lambda f: sort_key(f.severity))

    if args.as_json:
        print(format_json(findings, errors, args.min_severity))
    else:
        print(format_report(findings, errors, args.min_severity))

    return 1 if _should_fail(_reportable(findings, args.min_severity), args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
