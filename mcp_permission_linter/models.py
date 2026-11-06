"""Core data types: severity levels and findings."""

from dataclasses import dataclass, field

CRITICAL = "critical"
HIGH = "high"
MEDIUM = "medium"
LOW = "low"
INFO = "info"

SEVERITY_ORDER = {CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4}
SEVERITY_LABEL = {
    CRITICAL: "CRITICAL",
    HIGH: "HIGH",
    MEDIUM: "MEDIUM",
    LOW: "LOW",
    INFO: "INFO",
}


def sort_key(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 99)


@dataclass
class Finding:
    rule_id: str
    severity: str
    title: str
    file: str
    path: str
    detail: str
    explanation: str
    fix: str

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "title": self.title,
            "file": self.file,
            "path": self.path,
            "detail": self.detail,
            "explanation": self.explanation,
            "fix": self.fix,
        }


@dataclass
class Tool:
    name: str
    locator: str
    config_file: str = ""
    scopes: list = field(default_factory=list)
    args: list = field(default_factory=list)
    read_paths: list = field(default_factory=list)
    write_paths: list = field(default_factory=list)
    allow_paths: list = field(default_factory=list)
    network_declared: bool | None = None
    env: dict = field(default_factory=dict)


@dataclass
class Server:
    name: str
    config_file: str
    locator: str
    command: str | None = None
    args: list = field(default_factory=list)
    env: dict = field(default_factory=dict)
    scopes: list = field(default_factory=list)
    read_paths: list = field(default_factory=list)
    write_paths: list = field(default_factory=list)
    allow_paths: list = field(default_factory=list)
    network_declared: bool | None = None
    tools: list = field(default_factory=list)
