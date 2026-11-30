"""Only catalog text and normalized coordinates cross the reporting boundary."""
from dataclasses import dataclass, field
from hashlib import sha256
import json
from typing import Protocol

try:
    from pydantic.dataclasses import dataclass as validated_dataclass
except ImportError:
    from dataclasses import dataclass as validated_dataclass  # type: ignore[assignment]


LEVELS = ("unknown", "low", "medium", "high", "critical")


@validated_dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: str
    confidence: str
    cwe: str
    remediation: str


@validated_dataclass
class Finding:
    scanner: str
    rule: Rule
    path: str
    line: int
    column: int = 1
    package: str = ""
    version: str = ""
    advisory: str = ""
    cvss: tuple[str, ...] = ()
    evidence: str = "[redacted]"
    anchor: str = ""
    fingerprint: str = ""
    provenance: list[str] = field(default_factory=list)
    timestamp: str = ""
    status: str = "uncompared"
    score: int = 0
    factors: dict[str, int] = field(default_factory=dict)


def digest(*parts: object) -> str:
    return sha256(json.dumps(parts, ensure_ascii=True).encode()).hexdigest()


@dataclass(frozen=True)
class Source:
    path: str
    text: str


@dataclass
class Result:
    name: str
    state: str = "completed"
    diagnostics: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    packages: list[dict[str, str]] = field(default_factory=list)

    def add(self, finding: Finding) -> None:
        if len(self.findings) < 2048:
            self.findings.append(finding)
        else:
            self.gap("finding count limit")

    def gap(self, reason: str) -> None:
        self.state = "partial"
        if reason not in self.diagnostics:
            self.diagnostics.append(reason)


class Scanner(Protocol):
    name: str
    version: str
    scope: str

    def available(self) -> bool: ...
    def scan(self, files: tuple[Source, ...]) -> Result: ...


class Builtin:
    version = "1"
    def available(self) -> bool:
        return True
