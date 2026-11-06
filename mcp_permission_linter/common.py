"""Small helpers shared by checks: path matching, pattern detection, masking."""

import fnmatch
import re

WILDCARD_CHARS = ("*", "?", "$GLOB()")

URL_RE = re.compile(r"(https?://|ftp://|[a-z0-9.-]+\.(?:com|net|io|dev|ai|co|org)(?:/|\b))",
                    re.IGNORECASE)
WILDCARD_PATH_RE = re.compile(r"(?:^|[\s=,])(/|~/)[^\s]*\*")
SECRET_PREFIXES = (
    "sk-", "pk-", "rk-", "ghp_", "gho_", "ghu_", "ghs_", "github_pat_",
    "AKIA", "ASIA", "xoxb-", "xoxp-", "xoxa-", "AIza", "SLACK_BOT",
    "sk-proj-", "hf_", "glpat-", "dop_v1_", "npm_",
)
PLACEHOLDER_VALUES = (
    "<", ">", "changeme", "change-me", "your-", "xxx", "placeholder",
    "example", "insert ", "replace ", "todo", "fixme", "${", "$env", "$(",
    "$[", "file:", "vault:", "ref:", "secret://",
)


def globish_match(path: str, pattern: str) -> bool:
    """Match a path against a glob-ish allow/deny pattern.

    - fnmatch-style wildcards are honored
    - a bare directory pattern matches anything under it (prefix match)
    - '~' is expanded from HOME for compare only (never displayed expanded
      beyond what the config already says)
    """
    p = path.strip()
    pat = pattern.strip()
    if not p or not pat:
        return False
    norm_pat = pat.rstrip("/") or "/"
    if fnmatch.fnmatch(p, norm_pat) or fnmatch.fnmatch(p, norm_pat + "/*"):
        return True
    if "*" not in norm_pat and "?" not in norm_pat:
        if p == norm_pat or p.startswith(norm_pat + "/"):
            return True
        # '~'-relative or '~/'-relative config paths
        if norm_pat.startswith("~/") and p.startswith(norm_pat):
            return True
        if p == pat or p.startswith(pat.rstrip("*")):
            return True
    return False


def matches_any(path, patterns) -> bool:
    return any(globish_match(path, pat) for pat in patterns)


def has_wildcard(text: str) -> bool:
    return "*" in text or "??" in text or "**" in text


def looks_like_url(text: str) -> bool:
    return bool(URL_RE.search(text))


def looks_like_path(text: str) -> bool:
    return text.startswith(("/", "~/", "./")) or text.startswith("$HOME")


def wildcard_path_scope(text: str) -> bool:
    """A string that is (or contains) a filesystem path with a wildcard."""
    if has_wildcard(text) and looks_like_path(text.strip()):
        return True
    return bool(WILDCARD_PATH_RE.search(text)) or text.strip() in ("/", "~/", "~")


def is_placeholder(value: str) -> bool:
    if not value.strip():
        return True
    low = value.strip().lower()
    return any(marker in low for marker in PLACEHOLDER_VALUES) or low.startswith("unix:")


def looks_like_live_secret(value: str) -> bool:
    stripped = value.strip()
    if is_placeholder(stripped):
        return False
    for prefix in SECRET_PREFIXES:
        if stripped.startswith(prefix):
            return len(stripped) >= len(prefix) + 4
    return len(stripped) >= 16 and not stripped.startswith("/")


def mask_secret(value: str) -> str:
    shown = value.strip()[:3]
    return f"{shown}… ({len(value.strip())} chars)"
