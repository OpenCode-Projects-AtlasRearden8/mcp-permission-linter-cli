"""Tests for the document loader / config parsing."""

from mcp_permission_linter.loader import parse_document


class TestParseDocument:
    def test_claude_desktop_style(self):
        data = {"mcpServers": {"fs": {"command": "npx", "args": [], "env": {}}}}
        servers, tools = parse_document(data, "f.json")
        assert len(servers) == 1
        assert servers[0].name == "fs"
        assert not tools

    def test_flat_server_map(self):
        data = {"myserver": {"command": "python3", "args": ["x"], "env": {}}}
        servers, _ = parse_document(data, "f.json")
        assert len(servers) == 1 and servers[0].name == "myserver"

    def test_tool_manifest_object(self):
        data = {"name": "pack", "tools": [
            {"name": "t1", "scopes": ["fs:read:/a"]},
            {"name": "t2", "permissions": {"write": ["/b"]}},
        ]}
        _, tools = parse_document(data, "f.json")
        names = {t.name for t in tools}
        assert "t1" in names and "t2" in names

    def test_tool_manifest_list(self):
        data = [{"name": "t1", "scopes": ["fs:write:/data/*"]}]
        _, tools = parse_document(data, "f.json")
        assert len(tools) == 1
        assert tools[0].name == "t1"

    def test_scope_parsing_split(self):
        data = {"mcpServers": {"s": {
            "command": "x", "scopes": ["fs:read:/data", "fs:write:/data/out"],
            "permissions": {"allowlist": ["/data"]},
        }}}
        servers, _ = parse_document(data, "f.json")
        s = servers[0]
        assert s.read_paths == ["/data"]
        assert s.write_paths == ["/data/out"]
        assert s.allow_paths == ["/data"]

    def test_network_scope(self):
        data = {"mcpServers": {"s": {"command": "x", "scopes": ["network"]}}}
        servers, _ = parse_document(data, "f.json")
        assert servers[0].network_declared is True

    def test_permission_mapping_shape(self):
        data = {"mcpServers": {"s": {"command": "x", "permissions": {
            "filesystem": {"read": ["/r"], "write": ["/w"]},
            "allowlist": ["/w"],
        }}}}
        servers, _ = parse_document(data, "f.json")
        s = servers[0]
        assert s.read_paths == ["/r"]
        assert s.write_paths == ["/w"]

    def test_nested_tools_in_server(self):
        data = {"mcpServers": {"s": {"command": "x", "tools": [
            {"name": "inner", "scopes": ["fs:read:/z"]},
        ]}}}
        servers, _ = parse_document(data, "f.json")
        assert servers[0].tools[0].name == "inner"
        assert servers[0].tools[0].read_paths == ["/z"]
