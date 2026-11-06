# mcp-permission-linter

A stdlib-only CLI that audits your MCP server setups for **over-permission**.
It parses server configs and tool manifests, then hands you a severity-ranked
fix list — each finding explained "like a friend would": plain English, no
lecturing, no condescension.

Everything runs locally. No data leaves your machine, and secrets are never
printed in full (the linter masks them before displaying).

Built and maintained by **Asdale Dynamics, LLC** as part of Dylan Asdale's
beginner-friendly AI toolkit (see *The Massive AI Manual* and
dylanasdale.github.io). Whereas `mcp-client-tester-cli` checks live behavior
and `llm-config-linter-cli` checks endpoint configs, this tool checks the
**permissions** side: who can read, who can write, who can call home.

## What it finds

| Rule | Severity | Meaning |
|------|----------|---------|
| CFS001 | HIGH | Wildcard filesystem scope (`/**`, `/`, `~`, `*` patterns) |
| CFS002 | HIGH | Writable path outside the declared allowlist |
| CFS003 | MEDIUM | Writable path with no allowlist guarding it at all |
| CFS005 | LOW | Scope covers the whole filesystem root (`/` or `~`) |
| NET001 | INFO | Stdio server honestly declares network access |
| NET002 | HIGH | Network access **hidden** inside a stdio server (curl/wget/URLs) |
| NET003 | MEDIUM | Tool whose name/scopes look network-facing |
| ENV002 | HIGH | Env var shaped like a key, holding a live-looking value |
| ENV003 | CRITICAL | Same, plus it matches a known credential format (`sk-…`, `ghp_`, `AKIA`, …) — masked in the report |
| ENV001 | LOW | Placeholder credential value (safe for now, reminder only) |
| CPERM001 | MEDIUM | Config file is world-readable |
| CPERM002 | HIGH | Config file is world-writable |

## Quick start

```bash
# From source (no install needed, Python 3.9+):
python3 -m mcp_permission_linter path/to/config_or_folder

# Or install as a command:
pip install -e .
mcp-permission-linter ~/.claude.directory
```

```bash
mcp-permission-linter mcp_config.json tool_manifest.json --json
mcp-permission-linter . --min-severity medium
```

**Exit codes:** `0` clean (or nothing at/above `--fail-on`), `1` findings found,
`2` usage/IO error.

### Flags

```
paths                     config files or directories to scan (JSON)
--json                    machine-readable output
--min-severity LEVEL      only report critical/high/medium/low/info
--fail-on LEVEL           exit 1 if findings reach this level or higher (default: medium)
--version                 show version
```

## Config formats it understands (JSON only)

1. **Claude-Desktop style** — `{"mcpServers": {"name": {...}}}`
2. **Flat server map** — `{"name": {"command": ..., "args": ..., "env": ...}}`
3. **Tool manifest object** — `{"name": "pack", "tools": [...]}`
4. **Tool manifest list** — `[{"name": "tool", "scopes": [...]}]`

Permission keys recognized on servers and tools (all optional):

```
scopes         "fs:read:/data", "fs:write:/data/**", "network", bare paths
permissions    {"filesystem": {"read": [...], "write": [...]}, "allowlist": [...]}
filesystem/fs/paths            {"read": [...], "write": [...], "allow": [...]}
allowed_paths / allowlist / write_paths / read_paths   plain lists
network        true / false — declare it, don't hide it
```

## Safe by design

- Stdlib only — no third-party dependencies to audit
- Secret values are never printed raw; only a masked hint like `sk-… (58 chars)`
- Weird JSON is *reported as an error*, never crashes the run

## Development

```bash
python3 -m pytest tests -q          # full suite incl. leaky + secure fixtures
python3 -m pytest tests -q -x       # stop at first failure
```

`tests/fixtures/leaky/` holds deliberately bad configs (the fakes are
placeholders, not real secrets — the long tokens are random strings that match
credential *shapes* only). `tests/fixtures/secure/` holds clean ones.

## Known gaps

- YAML configs are not parsed yet (JSON only)
- No `--config` allowlist-your-own-exceptions flag yet
- Network detection is heuristic (looks for curl/wget, URLs, and package-name hints), not a sandbox trace
- As with `mcp-client-tester-cli` and `llm-config-linter-cli`, this is
  education tooling — a receipt printer for your permission posture, not a
  security certification.

## License

MIT — see `LICENSE`. Copyright (c) 2026 Asdale Dynamics, LLC.
