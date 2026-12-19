"""Config Confessions — Core data models, verdict tiers, and constants."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

VERSION = "0.1.0"
PROJECT_NAME = "Config Confessions"
SLUG = "config-confessions"
ALIAS = "cfg"

STATUS_PASS = "PASS"
STATUS_FAIL = "FAIL"
STATUS_WARNING = "WARNING"
STATUS_NOT_RUN = "NOT_RUN"
STATUS_UNKNOWN = "UNKNOWN"

SMOKE_OBSERVED = "OBSERVED_READ"
SMOKE_UNOBSERVED = "UNOBSERVED"
SMOKE_VERIFIED = "BEHAVIOR_VERIFIED"
SMOKE_NOT_RUN = "NOT_RUN"
SMOKE_UNKNOWN = "UNKNOWN"

PERTURB_VERIFIED = "BEHAVIOR_VERIFIED"
PERTURB_PLACEBO = "PLACEBO_NO_EFFECT"
PERTURB_TIMEOUT = "TIMEOUT"
PERTURB_NOT_RUN = "NOT_RUN"
PERTURB_UNKNOWN = "UNKNOWN"

FINDING_PENALTIES = {
    "SHADOWED_KEY": 20,
    "TYPO_SUSPECT": 18,
    "PLACEBO_NO_EFFECT": 18,
    "DEAD_KEY": 15,
    "DEFAULT_CLASH": 8,
    "GHOST_KEY": 8,
}

FINDING_SEVERITY = {
    "SHADOWED_KEY": "critical",
    "TYPO_SUSPECT": "high",
    "PLACEBO_NO_EFFECT": "high",
    "DEAD_KEY": "high",
    "DEFAULT_CLASH": "medium",
    "GHOST_KEY": "medium",
}

VERDICT_TIERS = [
    (
        90,
        "Under Oath",
        "Every declared parameter clocked in and did real work. Suspiciously honest.",
    ),
    (
        75,
        "Minor Perjury",
        "Most keys reported for duty; a few are quietly hiding in the break room.",
    ),
    (
        50,
        "Placebo Theater",
        "Half your YAML is decorative wallpaper taped over hardcoded constants.",
    ),
    (
        0,
        "Full Confession Required",
        "Your config file is a work of fiction. The training loop never even read the script.",
    ),
]

DETECTIVE_QUIPS = {
    "DEAD_KEY": "Parsed politely at startup, then left in an unmarked folder for the rest of the run.",
    "GHOST_KEY": "Code demands a key your config file swears does not exist.",
    "TYPO_SUSPECT": "One misplaced letter away from working; currently failing in silence.",
    "DEFAULT_CLASH": "Two sources claim authority over this default. Only one actually runs.",
    "SHADOWED_KEY": "Read from config just to keep up appearances, then overwritten with a hardcoded constant.",
    "PLACEBO_NO_EFFECT": "We altered this parameter in an isolated run. The program did not even blink.",
}


@dataclass
class ConfigEntry:
    key: str
    leaf: str
    value: Any
    display_value: str
    line: int
    is_secret: bool = False
    section: str = ""


@dataclass
class ParsedConfig:
    path: str
    fmt: str
    entries: dict[str, ConfigEntry] = field(default_factory=dict)
    raw_nested: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)


@dataclass
class CliFlag:
    name: str
    flags: list[str]
    default: Any
    has_default: bool
    file: str
    line: int
    # Subcommand path ("" for the root parser, "train" or "train eval" for nested subparsers)
    subcommand: str = ""
    # Argument group label, e.g. "mutually exclusive group" or "argument group 'optim'"
    group: str = ""
    # Where the default comes from: "add_argument" or "set_defaults"
    default_source: str = "add_argument"

    @property
    def context(self) -> str:
        """Human-readable parser context; empty for a plain flag on the root parser."""
        parts = []
        if self.subcommand:
            parts.append(f"subcommand '{self.subcommand}'")
        if self.group:
            parts.append(self.group)
        return ", ".join(parts)

    @property
    def display(self) -> str:
        """Flag spelling as shown in reports, e.g. `--lr` or `set_defaults(lr=...)`."""
        if self.flags:
            return ", ".join(self.flags)
        return f"set_defaults({self.name}=...)"


@dataclass
class SchemaField:
    name: str
    class_name: str
    annotation: str
    default: Any
    has_default: bool
    file: str
    line: int


@dataclass
class EnvRead:
    env_var: str
    default: Any
    file: str
    line: int


@dataclass
class ReadSite:
    key: str
    raw_expr: str
    kind: str  # subscript, get, attr, env
    default: Any
    has_default: bool
    file: str
    line: int
    assigned_var: str | None = None


@dataclass
class ShadowEvent:
    key: str
    var_name: str
    read_site: str
    overwrite_site: str
    hardcoded_value: str
    file: str
    line: int


@dataclass
class Finding:
    rule_id: str
    kind: str
    severity: str
    status: str
    key: str
    title: str
    message: str
    file: str
    line: int
    evidence: list[str] = field(default_factory=list)
    suggestion: str = ""
    quip: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "kind": self.kind,
            "severity": self.severity,
            "status": self.status,
            "key": self.key,
            "title": self.title,
            "message": self.message,
            "file": self.file.replace("\\", "/"),
            "line": self.line,
            "evidence": self.evidence,
            "suggestion": self.suggestion,
            "quip": self.quip,
        }


@dataclass
class ParameterLineage:
    key: str
    config_value: str
    config_line: int | None
    is_secret: bool = False
    cli_flag: str = "-"
    cli_default: str = "-"
    ast_read_sites: list[str] = field(default_factory=list)
    shadow_sites: list[str] = field(default_factory=list)
    smoke_status: str = SMOKE_NOT_RUN
    smoke_sites: list[str] = field(default_factory=list)
    perturb_status: str = PERTURB_NOT_RUN
    perturb_delta: str = "-"
    status: str = STATUS_PASS
    finding_kinds: list[str] = field(default_factory=list)
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "config_value": self.config_value,
            "config_line": self.config_line,
            "is_secret": self.is_secret,
            "cli_flag": self.cli_flag,
            "cli_default": self.cli_default,
            "ast_read_sites": self.ast_read_sites,
            "shadow_sites": self.shadow_sites,
            "smoke_status": self.smoke_status,
            "smoke_sites": self.smoke_sites,
            "perturb_status": self.perturb_status,
            "perturb_delta": self.perturb_delta,
            "status": self.status,
            "finding_kinds": self.finding_kinds,
            "notes": self.notes,
        }


@dataclass
class AuditReport:
    config_file: str
    entry_file: str
    files_inspected: list[str]
    score: int
    verdict: str
    verdict_quip: str
    lineage: list[ParameterLineage]
    findings: list[Finding]
    smoke_summary: dict[str, Any] = field(default_factory=dict)
    perturb_summary: dict[str, Any] = field(default_factory=dict)
    schema_dataclass: str = ""
    schema_pydantic: str = ""
    repair_diff: str = ""
    warnings: list[str] = field(default_factory=list)

    def status_counts(self) -> dict[str, int]:
        counts = {
            STATUS_PASS: 0,
            STATUS_FAIL: 0,
            STATUS_WARNING: 0,
            STATUS_NOT_RUN: 0,
            STATUS_UNKNOWN: 0,
        }
        for item in self.lineage:
            counts[item.status] = counts.get(item.status, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": PROJECT_NAME,
            "alias": ALIAS,
            "version": VERSION,
            "config_file": self.config_file.replace("\\", "/"),
            "entry_file": self.entry_file.replace("\\", "/"),
            "files_inspected": [f.replace("\\", "/") for f in self.files_inspected],
            "wiring_fidelity_score": self.score,
            "verdict": self.verdict,
            "verdict_quip": self.verdict_quip,
            "status_counts": self.status_counts(),
            "lineage": [item.to_dict() for item in self.lineage],
            "findings": [f.to_dict() for f in self.findings],
            "smoke_summary": self.smoke_summary,
            "perturb_summary": self.perturb_summary,
            "schema_dataclass": self.schema_dataclass,
            "schema_pydantic": self.schema_pydantic,
            "repair_diff": self.repair_diff,
            "warnings": self.warnings,
        }
