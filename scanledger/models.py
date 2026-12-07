"""Versioned canonical finding model and conservative identity rules."""
from dataclasses import asdict, dataclass, field
import hashlib
import json
import posixpath
from .errors import ScanLedgerError
from .validation import text

SEVERITIES = ("unknown", "info", "low", "medium", "high", "critical")
RANK = {s: i for i, s in enumerate(SEVERITIES)}


def severity(value):
    value = text(value, "severity").lower()
    aliases = {"error": "high", "warning": "medium", "warn": "medium", "note": "low", "none": "info"}
    result = aliases.get(value, value)
    if result not in RANK:
        raise ScanLedgerError("Unrecognized severity; refusing to silently downgrade it")
    return result


def artifact_path(value):
    """Normalize separators and dot segments without resolving files or URLs."""
    value = text(value, "artifact").replace("\\", "/")
    # Keep URI authority, scheme, encoding and query intact; never fetch a URI.
    return value if "://" in value else posixpath.normpath(value)


@dataclass(frozen=True)
class Finding:
    scanner: str
    rule: str
    severity: str
    artifact: str
    category: str = "code"
    line: int = 0
    column: int = 0
    end_line: int = 0
    end_column: int = 0
    package: str = ""
    installed: str = ""
    fixed: str = ""
    context: str = ""
    scanner_suppressed: bool = False

    @property
    def fingerprint(self):
        # Severity, recommended fix, and suppression status are mutable evidence.
        identity = ["scanledger-fp-v1", self.scanner, self.category, self.rule, self.artifact,
                    self.context, self.line, self.column, self.end_line, self.end_column,
                    self.package, self.installed]
        return hashlib.sha256(json.dumps(identity, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()

    def to_dict(self):
        return {"fingerprint": self.fingerprint, **asdict(self)}


@dataclass
class ParsedReport:
    format: str
    scanners: set = field(default_factory=set)
    findings: list = field(default_factory=list)
    diagnostics: list = field(default_factory=list)
    incomplete: bool = False
    versions: dict = field(default_factory=dict)

    def warn(self, code, *, incomplete=False):
        if code not in self.diagnostics:
            self.diagnostics.append(code)
        self.incomplete |= incomplete
