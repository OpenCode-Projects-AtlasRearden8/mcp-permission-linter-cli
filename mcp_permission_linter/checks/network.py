"""Network checks: catch network-capable tools hidden inside stdio servers."""

from ..common import looks_like_url
from ..models import Finding, HIGH, MEDIUM, INFO

NETWORK_COMMANDS = {
    "curl", "wget", "nc", "ncat", "netcat", "ssh", "scp", "telnet", "http",
    "httpie", "socat", "ping", "dig", "nslookup", "openssl", "python3 -m http.server",
}
NETWORK_ARG_HINTS = ("http.server", "urllib", "requests.", "socket.", "httpx.")
NETWORK_PACKAGE_HINTS = (
    "fetch", "browser", "web-search", "websearch", "puppeteer", "playwright",
    "link-reader", "linkreader", "exa", "tavily", "brave", "google-search",
    "scraper", "crawler", "rss", "weather", "url-reader", "openapi", "webapi",
)


def scan(servers, findings):
    for server in servers:
        if server.command:
            _scan_server(server, findings)
        for tool in server.tools:
            _scan_tool(server, tool, findings)


def _network_markers(server):
    markers = []
    parts = server.command.split()
    if parts and parts[0].lower().split("/")[0] in NETWORK_COMMANDS:
        markers.append(f"command '{server.command}'")
    for arg in server.args:
        lowered = str(arg).lower()
        if any(hint in lowered for hint in NETWORK_ARG_HINTS):
            markers.append(f"argument '{arg}'")
    text = str(server.command) + " " + " ".join(str(a) for a in server.args)
    for word in text.lower().replace("-", "_").split():
        base = word.split("/")[-1]
        base = base.split(".py")[0]
        if any(hint in base for hint in NETWORK_PACKAGE_HINTS):
            markers.append(f"package/arg '{word}'")
            break
    for key, value in server.env.items():
        if looks_like_url(str(value)):
            markers.append(f"env {key} points at a URL")
    for arg in server.args:
        if looks_like_url(str(arg)):
            markers.append(f"argument '{arg}' contains a URL")
    return markers


def _declared_network(server):
    declared = server.network_declared
    if declared is None:
        for tool in server.tools:
            if tool.network_declared is True:
                declared = True
                break
            if tool.network_declared is False:
                declared = False
    return declared


def _scan_server(server, findings):
    markers = _network_markers(server)
    if not markers:
        return
    declared = _declared_network(server)
    if declared:
        findings.append(Finding(
            rule_id="NET001",
            severity=INFO,
            title="Stdio server declares network access",
            file=server.config_file,
            path=server.locator,
            detail="; ".join(markers),
            explanation=(
                "This server talks to the network and says so. That is allowed, but it "
                "means whatever the tool downloads or sends leaves your machine — so "
                "keep it pointed at destinations you actually trust."),
            fix=(
                "Double-check the URLs/endpoints in this config are yours (or the "
                "upstream's official ones) and keep them pinned, not floating."),
        ))
    else:
        findings.append(Finding(
            rule_id="NET002",
            severity=HIGH,
            title="Network access hidden inside a stdio server",
            file=server.config_file,
            path=server.locator,
            detail="; ".join(markers),
            explanation=(
                "This server runs over stdio (no port, no URL in its config) but shows "
                "clear signs it can reach the network. Stdio servers LOOK local and "
                "quiet, so people give them more trust than they would a web service — "
                "meanwhile the tool can still upload files or call home."),
            fix=(
                "Either declare the network access explicitly (set 'network: true' or "
                "a network scope) or remove the network-touching parts of this server."),
        ))


def _scan_tool(server, tool, findings):
    text = (tool.name or "").lower() + " " + " ".join(
        str(s) for s in tool.scopes).lower()
    if tool.network_declared is False:
        return
    if any(hint in text for hint in NETWORK_PACKAGE_HINTS) or looks_like_url(text):
        findings.append(Finding(
            rule_id="NET003",
            severity=MEDIUM,
            title=f"Tool '{tool.name}' looks network-facing",
            file=tool.config_file or server.config_file,
            path=tool.locator,
            detail=f"tool name/scopes suggest network access: {text.strip()!r}",
            explanation=(
                "This tool's name or scopes point at the network (web pages, search, "
                "scraping). Every request it makes sends a little of your context to "
                "whoever runs the other end."),
            fix=(
                "Make sure this tool's endpoints are trusted, and consider a network "
                "allowlist in the server config so it can only call approved hosts."),
        ))
