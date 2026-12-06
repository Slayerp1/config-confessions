"""Config Confessions — Opt-in one-key-at-a-time perturbation runner."""

from __future__ import annotations

import hashlib
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import (
    DETECTIVE_QUIPS,
    FINDING_SEVERITY,
    PERTURB_PLACEBO,
    PERTURB_TIMEOUT,
    PERTURB_UNKNOWN,
    PERTURB_VERIFIED,
    SMOKE_VERIFIED,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_UNKNOWN,
    Finding,
    ParameterLineage,
    ParsedConfig,
)
from .parsers import write_perturbed_config
from .static_wiring import IGNORED_DIRS, compute_score

ARTIFACT_EXTS = {".json", ".txt", ".log", ".csv", ".yaml", ".yml", ".tsv"}


@dataclass
class PerturbOutcome:
    key: str
    original_display: str
    perturbed_display: str
    status: str  # BEHAVIOR_VERIFIED, PLACEBO_NO_EFFECT, TIMEOUT, UNKNOWN
    delta: str
    timed_out: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "original_display": self.original_display,
            "perturbed_display": self.perturbed_display,
            "status": self.status,
            "delta": self.delta,
            "timed_out": self.timed_out,
        }


@dataclass
class PerturbSummary:
    ran: bool
    command: str
    baseline_ok: bool = True
    outcomes: list[PerturbOutcome] = field(default_factory=list)
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ran": self.ran,
            "command": self.command,
            "baseline_ok": self.baseline_ok,
            "tested_count": len(self.outcomes),
            "outcomes": [o.to_dict() for o in self.outcomes],
            "error": self.error,
        }


def _rewrite_cmd(cmd: str) -> list[str]:
    parts = shlex.split(cmd, posix=(os.name != "nt"))
    if parts and parts[0] in ("python", "python3"):
        return [sys.executable, *parts[1:]]
    return parts


def _snapshot_artifacts(work_dir: Path) -> dict[str, str]:
    """Hash lightweight text/metric files inside temp workspace for delta comparison."""
    hashes: dict[str, str] = {}
    for p in work_dir.rglob("*"):
        if not p.is_file():
            continue
        if any(part in IGNORED_DIRS for part in p.parts):
            continue
        if p.suffix.lower() not in ARTIFACT_EXTS:
            continue
        try:
            rel = str(p.relative_to(work_dir)).replace("\\", "/")
            hashes[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        except Exception:
            pass
    return hashes


def _choose_perturbed_value(val: Any) -> Any:
    if isinstance(val, bool):
        return not val
    if isinstance(val, int):
        return val + 17 if val >= 0 else val - 17
    if isinstance(val, float):
        if val == 0.0:
            return 0.42
        return round(val * 10.0, 8)
    if isinstance(val, str):
        return f"{val}_cfg_perturbed"
    if isinstance(val, list):
        return list(val) + ["_cfg_perturbed"]
    return "cfg_perturbed"


def _run_once(
    src_root: Path,
    rel_cfg: Path,
    cmd_parts: list[str],
    timeout: float,
    perturb_key: str | None = None,
    new_val: Any = None,
) -> tuple[bool, bool, int | None, str, dict[str, str], str]:
    with tempfile.TemporaryDirectory(prefix="cfg-perturb-") as tmp:
        work_dir = Path(tmp) / "workspace"
        shutil.copytree(
            src_root,
            work_dir,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".venv", "venv", "node_modules"),
        )
        cfg_copy = work_dir / rel_cfg
        if perturb_key is not None:
            write_perturbed_config(cfg_copy, cfg_copy, perturb_key, new_val)

        before = _snapshot_artifacts(work_dir)
        # Do not let config file edit itself count as runtime artifact delta
        before.pop(str(rel_cfg).replace("\\", "/"), None)
        try:
            proc = subprocess.run(
                cmd_parts,
                cwd=str(work_dir),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired:
            return False, True, None, "", {}, f"Timed out after {timeout}s"
        except Exception as exc:
            return False, False, None, "", {}, str(exc)

        after = _snapshot_artifacts(work_dir)
        after.pop(str(rel_cfg).replace("\\", "/"), None)
        changed_files = {k: v for k, v in after.items() if before.get(k) != v}
        combined_out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        return True, False, proc.returncode, combined_out, changed_files, ""


def run_perturbation_check(
    project_root: str | Path,
    parsed_cfg: ParsedConfig,
    smoke_cmd: str,
    keys: list[str] | None = None,
    timeout: float = 15.0,
) -> PerturbSummary:
    """Perturb one safe key at a time in isolated temp copies and verify runtime sensitivity."""
    src_root = Path(project_root).resolve()
    cfg_abs = Path(parsed_cfg.path).resolve()
    try:
        rel_cfg = cfg_abs.relative_to(src_root)
    except ValueError:
        return PerturbSummary(
            ran=False,
            command=smoke_cmd,
            baseline_ok=False,
            error=f"Config file {cfg_abs} must sit inside project root {src_root} for isolated perturbation.",
        )

    cmd_parts = _rewrite_cmd(smoke_cmd)
    ok, timed_out, base_rc, base_out, base_files, err = _run_once(src_root, rel_cfg, cmd_parts, timeout)
    if not ok:
        return PerturbSummary(
            ran=True,
            command=smoke_cmd,
            baseline_ok=False,
            error=err or "Baseline command failed to execute.",
        )

    selected: list[str] = []
    if keys:
        for req in keys:
            req_s = req.strip()
            if req_s in parsed_cfg.entries and not parsed_cfg.entries[req_s].is_secret:
                selected.append(req_s)
            else:
                # Match by leaf name
                for full, entry in parsed_cfg.entries.items():
                    if entry.leaf == req_s and not entry.is_secret and full not in selected:
                        selected.append(full)
    else:
        selected = [full for full, entry in parsed_cfg.entries.items() if not entry.is_secret]

    outcomes: list[PerturbOutcome] = []
    for key in selected:
        entry = parsed_cfg.entries[key]
        new_val = _choose_perturbed_value(entry.value)
        p_ok, p_timeout, p_rc, p_out, p_files, p_err = _run_once(
            src_root,
            rel_cfg,
            cmd_parts,
            timeout,
            perturb_key=key,
            new_val=new_val,
        )
        if p_timeout:
            outcomes.append(
                PerturbOutcome(
                    key=key,
                    original_display=entry.display_value,
                    perturbed_display=repr(new_val),
                    status=PERTURB_TIMEOUT,
                    delta=f"Timed out after {timeout}s",
                    timed_out=True,
                )
            )
            continue
        if not p_ok:
            outcomes.append(
                PerturbOutcome(
                    key=key,
                    original_display=entry.display_value,
                    perturbed_display=repr(new_val),
                    status=PERTURB_UNKNOWN,
                    delta=p_err or "Runner error",
                )
            )
            continue

        rc_changed = p_rc != base_rc
        out_changed = p_out != base_out
        files_changed = p_files != base_files
        if rc_changed or out_changed or files_changed:
            reasons: list[str] = []
            if out_changed:
                reasons.append("stdout/logs changed")
            if files_changed:
                reasons.append("artifacts changed")
            if rc_changed:
                reasons.append(f"exit code {base_rc}->{p_rc}")
            outcomes.append(
                PerturbOutcome(
                    key=key,
                    original_display=entry.display_value,
                    perturbed_display=repr(new_val),
                    status=PERTURB_VERIFIED,
                    delta=", ".join(reasons),
                )
            )
        else:
            outcomes.append(
                PerturbOutcome(
                    key=key,
                    original_display=entry.display_value,
                    perturbed_display=repr(new_val),
                    status=PERTURB_PLACEBO,
                    delta="Zero observable delta in stdout, logs, or artifacts",
                )
            )

    return PerturbSummary(ran=True, command=smoke_cmd, baseline_ok=True, outcomes=outcomes)


def apply_perturb_to_report(
    lineage: list[ParameterLineage],
    findings: list[Finding],
    parsed_cfg: ParsedConfig,
    summary: PerturbSummary,
) -> int:
    """Merge perturbation outcomes into lineage and findings, returning updated score."""
    if not summary.ran:
        return compute_score(findings)

    by_key = {o.key: o for o in summary.outcomes}
    for item in lineage:
        out = by_key.get(item.key)
        if out is None:
            continue
        item.perturb_status = out.status
        item.perturb_delta = out.delta
        if out.status == PERTURB_VERIFIED:
            if item.smoke_status != "NOT_RUN":
                item.smoke_status = SMOKE_VERIFIED
            if item.status == STATUS_UNKNOWN:
                item.status = STATUS_PASS
        elif out.status == PERTURB_TIMEOUT:
            if item.status == STATUS_PASS:
                item.status = STATUS_UNKNOWN
        elif out.status == PERTURB_PLACEBO:
            item.status = STATUS_FAIL
            if "PLACEBO_NO_EFFECT" not in item.finding_kinds:
                item.finding_kinds.append("PLACEBO_NO_EFFECT")
            # Avoid duplicate finding if already flagged as DEAD_KEY / SHADOWED_KEY? Keep explicit runtime placebo finding!
            centry = parsed_cfg.entries.get(item.key)
            findings.append(
                Finding(
                    rule_id="CFG-PERTURB-001",
                    kind="PLACEBO_NO_EFFECT",
                    severity=FINDING_SEVERITY["PLACEBO_NO_EFFECT"],
                    status=STATUS_FAIL,
                    key=item.key,
                    title=f"Perturbing '{item.key}' produced zero observable effect",
                    message=(
                        f"Changing '{item.key}' from {out.original_display} to {out.perturbed_display} "
                        f"produced identical stdout, logs, and artifacts."
                    ),
                    file=parsed_cfg.path,
                    line=centry.line if centry else 1,
                    evidence=[f"Command: {summary.command}", f"Delta: {out.delta}"],
                    suggestion=f"Verify '{item.key}' actually drives downstream logic rather than being overwritten or ignored.",
                    quip=DETECTIVE_QUIPS["PLACEBO_NO_EFFECT"],
                )
            )

    return compute_score(findings)
