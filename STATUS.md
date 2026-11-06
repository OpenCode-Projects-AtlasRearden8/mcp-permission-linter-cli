# STATUS.md — mcp-permission-linter

## What was built

`mcp-permission-linter` — a stdlib-only Python 3.9+ CLI that audits MCP server
configs and tool manifests for over-permission. It parses four JSON config
shapes (Claude-Desktop style, flat server maps, tool-manifest objects and
lists), recognizes common permission keys (`scopes`, `permissions`,
`filesystem`, `allowlist`, `read/write_paths`, `network`, `env`, `tools`), and
runs five families of checks:

1. **Wildcard filesystem scopes** (CFS001/CFS005) — `/**`, `/`, `~` patterns
2. **Writes outside allowlists** (CFS002/CFS003) — write grants not covered by, or missing, an allowlist
3. **Network access hidden in stdio servers** (NET001/NET002/NET003) — curl/wget/URLs/network package names with no `network: true` declaration
4. **Credential-shaped env vars** (ENV001/ENV002/ENV003) — values matching known credential formats are flagged CRITICAL and always masked (`sk-… (58 chars)`), never printed raw
5. **Config file permissions** (CPERM001/CPERM002) — world-readable/writable config files, walked into directories too

Output is a severity-ranked report (CRITICAL → INFO) where every finding gets
a plain-English explanation and a concrete fix, plus a ranked fix list at the
end. `--json` gives machine-readable output for pipelines.

## How to run it

```bash
# As an installed command:
pip install -e .
mcp-permission-linter <path-or-folder> [--json] [--min-severity medium] [--fail-on medium]

# From source without installing:
python3 -m mcp_permission_linter <path-or-folder>
```

Exit codes: `0` clean, `1` findings at/above `--fail-on` (default: medium),
`2` usage/IO error. Invalid JSON files are reported as scan errors, never a
crash.

## Verification results

- `python3 -m pytest tests -q` → **39 passed, 0 failed** (Python 3.13.5, pytest 9.1.1)
- `pip install -e .` → succeeds; console script `mcp-permission-linter` works (`--version` → 0.1.0)
- End-to-end: scanning `tests/fixtures/leaky/` yields 20+ findings including
  CRITICAL-level ENV003 hits and exits 1 at `--fail-on medium`; scanning
  secure fixtures (copied to a temp dir and `chmod`-restricted to 0o640)
  yields only INFO/LOW notices and exits 0
- Self-scan of the repo flags its own leaky fixtures by design — those are the
  test inputs and are clearly labeled; the token strings in them are random
  shape-matching fakes, not real credentials
- No third-party runtime dependencies; suite has no network access

## Known gaps

- YAML/TOML configs are not parsed yet (JSON only)
- Network detection is heuristic (command names, URL strings, package-name hints) — not a sandbox trace of what a server actually did
- No per-project "suppress rule X for this entry" config file yet
- Glob matching is fnmatch-based; exotic glob flavors (`extglob`, `globstar` subtleties beyond `**`) are approximated
- Windows file-permission semantics are coarser than POSIX modes; the perm check is POSIX-oriented
- Findings are advisory audit output — not a security certification

Educational tooling by Asdale Dynamics, LLC. See README.md and LICENSE (MIT,
Copyright (c) 2026 Asdale Dynamics, LLC).
