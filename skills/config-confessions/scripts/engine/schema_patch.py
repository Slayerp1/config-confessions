"""Config Confessions — Strict schema generator and non-mutating wiring repair diff builder."""

from __future__ import annotations

import difflib
import re
from pathlib import Path
from typing import Any

from .models import Finding, ParsedConfig


def _py_type(val: Any) -> str:
    if isinstance(val, bool):
        return "bool"
    if isinstance(val, int):
        return "int"
    if isinstance(val, float):
        return "float"
    if isinstance(val, str):
        return "str"
    if isinstance(val, list):
        return "list[Any]"
    if isinstance(val, dict):
        return "dict[str, Any]"
    return "Any"


def _safe_ident(name: str) -> str:
    cleaned = re.sub(r"[^0-9a-zA-Z_]", "_", name)
    if cleaned and cleaned[0].isdigit():
        cleaned = f"k_{cleaned}"
    return cleaned or "field"


def _class_name_for_section(section: str) -> str:
    parts = [p.capitalize() for p in re.split(r"[^0-9a-zA-Z]+", section) if p]
    return "".join(parts) + "Config" if parts else "SectionConfig"


def generate_dataclass_schema(parsed_cfg: ParsedConfig) -> str:
    """Generate zero-dependency strict dataclass validation boilerplate."""
    grouped: dict[str, list[tuple[str, Any, bool]]] = {}
    for full, entry in parsed_cfg.entries.items():
        sect = entry.section or ""
        grouped.setdefault(sect, []).append((entry.leaf, entry.value, entry.is_secret))

    lines = [
        "from __future__ import annotations",
        "",
        "from dataclasses import dataclass, field",
        "from typing import Any",
        "",
    ]

    nested_sections = [s for s in grouped if s]
    for sect in sorted(nested_sections):
        cls_name = _class_name_for_section(sect)
        lines.append("@dataclass(frozen=True)")
        lines.append(f"class {cls_name}:")
        for leaf, val, secret in grouped[sect]:
            ident = _safe_ident(leaf)
            tname = _py_type(val)
            default_repr = '""  # secret injected from env' if secret else repr(val)
            lines.append(f"    {ident}: {tname} = {default_repr}")
        lines.extend(["", ""])

    lines.append("@dataclass(frozen=True)")
    lines.append("class ExperimentConfig:")
    top_items = grouped.get("", [])
    if not top_items and not nested_sections:
        lines.append("    pass")
    for leaf, val, secret in top_items:
        ident = _safe_ident(leaf)
        tname = _py_type(val)
        default_repr = '""  # secret injected from env' if secret else repr(val)
        lines.append(f"    {ident}: {tname} = {default_repr}")
    for sect in sorted(nested_sections):
        ident = _safe_ident(sect.replace(".", "_"))
        cls_name = _class_name_for_section(sect)
        lines.append(f"    {ident}: {cls_name} = field(default_factory={cls_name})")

    lines.extend(
        [
            "",
            "    @classmethod",
            "    def from_dict(cls, raw: dict[str, Any]) -> 'ExperimentConfig':",
            "        allowed = set(cls.__dataclass_fields__.keys())",
            "        unknown = set(raw.keys()) - allowed",
            "        if unknown:",
            '            raise ValueError(f"Unknown config keys rejected: {sorted(unknown)}")',
        ]
    )
    if nested_sections:
        lines.append("        kwargs: dict[str, Any] = {}")
        for leaf, _, _ in top_items:
            ident = _safe_ident(leaf)
            lines.append(f"        if {leaf!r} in raw: kwargs[{ident!r}] = raw[{leaf!r}]")
        for sect in sorted(nested_sections):
            ident = _safe_ident(sect.replace(".", "_"))
            cls_name = _class_name_for_section(sect)
            lines.append(f"        if {sect!r} in raw and isinstance(raw[{sect!r}], dict):")
            lines.append(f"            kwargs[{ident!r}] = {cls_name}(**raw[{sect!r}])")
        lines.append("        return cls(**kwargs)")
    else:
        lines.append("        return cls(**raw)")

    return "\n".join(lines) + "\n"


def generate_pydantic_schema(parsed_cfg: ParsedConfig) -> str:
    """Generate strict Pydantic v2 BaseModel validation boilerplate (extra='forbid')."""
    grouped: dict[str, list[tuple[str, Any, bool]]] = {}
    for full, entry in parsed_cfg.entries.items():
        sect = entry.section or ""
        grouped.setdefault(sect, []).append((entry.leaf, entry.value, entry.is_secret))

    lines = [
        "from __future__ import annotations",
        "",
        "from typing import Any",
        "from pydantic import BaseModel, ConfigDict, Field",
        "",
    ]

    nested_sections = [s for s in grouped if s]
    for sect in sorted(nested_sections):
        cls_name = _class_name_for_section(sect)
        lines.append(f"class {cls_name}(BaseModel):")
        lines.append('    model_config = ConfigDict(extra="forbid", frozen=True)')
        for leaf, val, secret in grouped[sect]:
            ident = _safe_ident(leaf)
            tname = _py_type(val)
            default_repr = '""' if secret else repr(val)
            lines.append(f"    {ident}: {tname} = Field(default={default_repr})")
        lines.extend(["", ""])

    lines.append("class ExperimentConfig(BaseModel):")
    lines.append('    model_config = ConfigDict(extra="forbid", frozen=True)')
    for leaf, val, secret in grouped.get("", []):
        ident = _safe_ident(leaf)
        tname = _py_type(val)
        default_repr = '""' if secret else repr(val)
        lines.append(f"    {ident}: {tname} = Field(default={default_repr})")
    for sect in sorted(nested_sections):
        ident = _safe_ident(sect.replace(".", "_"))
        cls_name = _class_name_for_section(sect)
        lines.append(f"    {ident}: {cls_name} = Field(default_factory={cls_name})")

    return "\n".join(lines) + "\n"


def generate_wiring_repair_diff(
    parsed_cfg: ParsedConfig,
    findings: list[Finding],
    project_root: str | Path,
) -> str:
    """Build non-mutating unified diff proposals for SHADOWED_KEY, TYPO_SUSPECT, and DEFAULT_CLASH."""
    root = Path(project_root).resolve()
    patches: list[str] = []
    file_edits: dict[Path, list[tuple[int, str, str]]] = {}

    for f in findings:
        if f.kind not in ("SHADOWED_KEY", "TYPO_SUSPECT", "DEFAULT_CLASH"):
            continue
        p = Path(f.file)
        if not p.is_absolute():
            p = (root / f.file).resolve()
        if not p.is_file():
            continue
        lines = p.read_text(encoding="utf-8").splitlines()
        if not (1 <= f.line <= len(lines)):
            continue
        orig_line = lines[f.line - 1]
        new_line = orig_line
        if f.kind == "SHADOWED_KEY":
            # Comment out the hardcoded overwrite
            indent = orig_line[: len(orig_line) - len(orig_line.lstrip())]
            new_line = f"{indent}# [cfg-fix] removed hardcoded overwrite: {orig_line.strip()}"
        elif f.kind == "TYPO_SUSPECT":
            # Replace ghost key string with canonical declared key leaf
            leaf = f.key.split(".")[-1]
            m = re.search(r"(['\"])([A-Za-z0-9_.-]+)\1", orig_line)
            if m:
                new_line = orig_line.replace(m.group(0), f"{m.group(1)}{leaf}{m.group(1)}", 1)
        elif f.kind == "DEFAULT_CLASH":
            # Suggest default=None on argparse lines
            if "add_argument" in orig_line and "default=" in orig_line:
                new_line = re.sub(r"default\s*=\s*[^,)]+", "default=None", orig_line, count=1)

        if new_line != orig_line:
            file_edits.setdefault(p, []).append((f.line, orig_line, new_line))

    for p, edits in sorted(file_edits.items()):
        orig_lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
        updated_lines = list(orig_lines)
        for lineno, _, new_text in edits:
            ending = "\n" if updated_lines[lineno - 1].endswith("\n") else ""
            updated_lines[lineno - 1] = new_text + ending
        try:
            rel = str(p.relative_to(root)).replace("\\", "/")
        except ValueError:
            rel = p.name
        diff = difflib.unified_diff(
            orig_lines,
            updated_lines,
            fromfile=f"a/{rel}",
            tofile=f"b/{rel}",
        )
        diff_txt = "".join(diff)
        if diff_txt:
            patches.append(diff_txt)

    if not patches:
        return "# No mechanical Python wiring edits suggested (check DEAD_KEY entries in config).\n"
    return "\n".join(patches)
