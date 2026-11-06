"""Find MCP config files and tool manifests and turn them into Server/Tool objects.

Accepted shapes (JSON only, stdlib parser):

1. Claude-Desktop style:  {"mcpServers": {"<name>": {...}, ...}}
2. Flat server map:       {"<name>": {"command": ..., "args": ..., "env": ...}}
3. Tool manifest object:  {"name": "...", "tools": [ ... ]}
4. Tool manifest list:    [ {"name": "...", "scopes": [...]}, ... ]

Server entries may use these permission-related keys (all optional):

  scopes / permissions / filesystem / fs / paths / allowed_paths /
  allowlist / allow / read_paths / writable_paths / write / env / tools / network
"""

import json
import os

from .models import Server, Tool

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".tox"}
SERVER_LIST_KEYS = ("mcpServers", "mcp_servers", "servers")
PERM_MAPPING_KEYS = ("permissions", "filesystem", "fs", "paths")
PERM_LIST_KEYS = {
    "read": ("read", "read_paths", "readable_paths", "readonly"),
    "write": ("write", "write_paths", "writable_paths", "writable"),
    "allow": ("allow", "allowed", "allow_paths", "allowed_paths", "allowlist"),
}

SERVER_HINT_KEYS = (
    "command", "args", "env", "scopes", "permissions", "filesystem",
    "fs", "paths", "tools", "network", "allowed_paths", "allowlist",
    "allow", "read_paths", "writable_paths", "write",
)
TOOL_HINT_KEYS = ("name", "scopes", "permissions", "filesystem", "network", "tools")


def _as_list(value):
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, (list, tuple)):
        return [str(v) for v in value]
    return []


def _looks_like_server(entry) -> bool:
    return isinstance(entry, dict) and any(k in entry for k in SERVER_HINT_KEYS)


def _looks_like_tool(entry) -> bool:
    return isinstance(entry, dict) and any(k in entry for k in TOOL_HINT_KEYS)


def _bucket_key(key: str):
    """Classify a permission-ish key into read/write/allow/env/network or None."""
    k = key.lower().strip()
    if k in PERM_LIST_KEYS["read"]:
        return "read"
    if k in PERM_LIST_KEYS["write"]:
        return "write"
    if k in PERM_LIST_KEYS["allow"]:
        return "allow"
    if k == "network":
        return "network"
    if k == "env":
        return "env"
    return None


def _collect_mapping(entry, mapping):
    """Walk a permissions/filesystem-style mapping and bucket its paths."""
    for key, value in mapping.items():
        kind = _bucket_key(key)
        if kind in ("read", "write", "allow"):
            getattr(entry, f"{kind}_paths" if kind != "allow" else "allow_paths").extend(
                _as_list(value))
            continue
        if kind == "network" and isinstance(value, bool):
            entry.network_declared = value
            continue
        if isinstance(value, dict):
            for sub_key, sub_value in value.items():
                sub = _bucket_key(sub_key)
                if sub == "read":
                    entry.read_paths.extend(_as_list(sub_value))
                elif sub == "write":
                    entry.write_paths.extend(_as_list(sub_value))
                elif sub == "allow":
                    entry.allow_paths.extend(_as_list(sub_value))
        elif isinstance(value, list) and key.lower() in ("scopes", "scope"):
            entry.scopes.extend(_as_list(value))


def _collect_perm_keys(entry, raw):
    for key, value in raw.items():
        kind = _bucket_key(key)
        if kind == "read":
            entry.read_paths.extend(_as_list(value))
        elif kind == "write":
            entry.write_paths.extend(_as_list(value))
        elif kind == "allow":
            entry.allow_paths.extend(_as_list(value))
        elif key.lower() in PERM_MAPPING_KEYS and isinstance(value, dict):
            _collect_mapping(entry, value)
        elif isinstance(value, list) and key.lower() in ("scope", "scoped_paths"):
            entry.scopes.extend(_as_list(value))


def _apply_scopes(entry, scopes):
    """Parse scope strings like 'fs:read:/data/**', 'write:/tmp/*', 'network'."""
    for scope in scopes:
        s = str(scope).strip()
        if not s:
            continue
        lowered = s.lower()
        if lowered.startswith("network"):
            truthy = not lowered.split(":", 1)[-1].startswith("false")
            entry.network_declared = truthy if entry.network_declared is None else (
                entry.network_declared and truthy)
            continue
        parts = s.split(":", 2)
        access = None
        target = s
        head = parts[0].strip().lower()
        if head in ("fs", "file", "path", "filesystem") and len(parts) >= 2:
            if len(parts) == 3:
                access = parts[1].strip().lower()
                target = parts[2].strip()
            else:
                target = parts[1].strip()
        elif head in ("read", "write") and len(parts) >= 2:
            access = head
            target = parts[-1].strip()
        if access == "read":
            entry.read_paths.append(target)
        elif access == "write":
            entry.write_paths.append(target)
        else:
            # Bare path scope: treat as read+write (conservative for an auditor).
            entry.read_paths.append(target)
            entry.write_paths.append(target)


def _finalize(entry, raw):
    if raw.get("env", {}) and isinstance(raw.get("env"), dict):
        entry.env = dict(raw["env"])
    if isinstance(raw.get("network"), bool):
        entry.network_declared = raw["network"]
    if entry.scopes:
        scopes_snapshot = list(entry.scopes)
        entry.scopes = []
        _apply_scopes(entry, scopes_snapshot)


def _make_tool(raw, idx, locator, config_file) -> Tool:
    tool = Tool(name=str(raw.get("name", f"tool-{idx}")), locator=locator,
                config_file=config_file)
    tool.scopes.extend(_as_list(raw.get("scopes", raw.get("scope"))))
    _collect_perm_keys(tool, raw)
    _finalize(tool, raw)
    return tool


def _make_server(raw, name, config_file, locator) -> Server:
    server = Server(name=str(name), config_file=config_file, locator=locator)
    if raw.get("command") is not None:
        server.command = str(raw["command"])
    server.args.extend(_as_list(raw.get("args")))
    server.scopes.extend(_as_list(raw.get("scopes", raw.get("scope"))))
    _collect_perm_keys(server, raw)
    _finalize(server, raw)
    raw_tools = raw.get("tools")
    if isinstance(raw_tools, list):
        for idx, t in enumerate(raw_tools):
            if not isinstance(t, dict):
                continue
            server.tools.append(_make_tool(t, idx, f"{locator}.tools[{idx}]", config_file))
    return server


def parse_document(data, config_file):
    """Return (servers, tools) parsed from one JSON document."""
    if isinstance(data, list):
        tools = []
        for idx, item in enumerate(data):
            if isinstance(item, dict) and _looks_like_tool(item):
                tools.append(_make_tool(item, idx, f"{os.path.basename(config_file)}[{idx}]",
                                        config_file))
        return [], tools

    if not isinstance(data, dict):
        return [], []

    # Claude-Desktop style / named server blocks.
    for root_key in SERVER_LIST_KEYS:
        mapping = data.get(root_key)
        if isinstance(mapping, dict):
            servers = []
            for name, entry in mapping.items():
                if not isinstance(entry, dict):
                    continue
                servers.append(_make_server(
                    entry, name, config_file, f"{root_key}.{name}"))
            return servers, []

    # Bare server map: every top-level entry that looks like a server.
    if any(_looks_like_server(v) and (k in v.get("env", {}) or "command" in v)
           for k, v in data.items()) and data.get("tools") is None:
        servers = []
        for name, entry in data.items():
            if isinstance(entry, dict) and _looks_like_server(entry):
                servers.append(_make_server(
                    entry, name, config_file, f"mcpServers.{name}"))
        if servers:
            return servers, []

    # Tool manifest object (top level or nested "tools" list).
    if isinstance(data.get("tools"), list) or _looks_like_tool(data):
        manifests = []
        if _looks_like_tool(data) and data.get("name"):
            manifests.append(_make_tool(data, 0, os.path.basename(config_file), config_file))
        for idx, t in enumerate(data.get("tools") or []):
            if isinstance(t, dict) and _looks_like_tool(t):
                manifests.append(_make_tool(t, idx, f"tools[{idx}]", config_file))
        return [], manifests

    return [], []


def iter_candidates(paths):
    """Yield candidate JSON file paths from files and directories."""
    for path in paths:
        target = os.path.abspath(path)
        if os.path.isfile(target):
            yield target
        elif os.path.isdir(target):
            for root, dirs, files in os.walk(target):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
                for fname in sorted(files):
                    if fname.endswith(".json") or fname == ".mcp.json":
                        yield os.path.join(root, fname)


def load_documents(paths):
    """Load all JSON documents. Returns (docs, errors):
    docs = list of (path, parsed_data); errors = list of (path, message)."""
    docs, errors, seen = [], [], set()
    for fpath in iter_candidates(paths):
        if fpath in seen:
            continue
        seen.add(fpath)
        try:
            with open(fpath, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, UnicodeDecodeError) as exc:
            errors.append((fpath, f"cannot read file: {exc}"))
            continue
        except json.JSONDecodeError as exc:
            errors.append((fpath, f"invalid JSON: {exc}"))
            continue
        docs.append((fpath, data))
    return docs, errors


def collect_servers_and_tools(paths):
    """Parse every candidate file into Server and Tool objects."""
    servers, tools, errors = [], [], []
    docs, load_errors = load_documents(paths)
    errors.extend(load_errors)
    for fpath, data in docs:
        doc_servers, doc_tools = parse_document(data, fpath)
        servers.extend(doc_servers)
        tools.extend(doc_tools)
    return servers, tools, errors
