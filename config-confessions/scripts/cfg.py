#!/usr/bin/env python3
"""Config Confessions (`cfg`) — Deadpan internal-affairs detective for placebo YAML keys."""

from __future__ import annotations

import argparse
import importlib.util
import json
import platform
import shutil
import sys
from pathlib import Path
from typing import Any

# Ensure sibling `engine` package is importable whether invoked directly or via launcher
SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from engine.models import (
    ALIAS,
    PROJECT_NAME,
    STATUS_FAIL,
    VERDICT_TIERS,
    VERSION,
    AuditReport,
)
from engine.parsers import parse_config_file
from engine.perturb_check import apply_perturb_to_report, run_perturbation_check
from engine.reporters import (
    render_html,
    render_json,
    render_markdown,
    render_sarif,
    render_terminal,
)
from engine.schema_patch import (
    generate_dataclass_schema,
    generate_pydantic_schema,
    generate_wiring_repair_diff,
)
from engine.smoke_tracer import apply_smoke_to_lineage, run_smoke_trace
from engine.static_wiring import analyze_static_wiring

HOST_TARGETS = {
    "claude": Path(".claude") / "skills" / "cfg",
    "antigravity": Path(".agents") / "skills" / "cfg",
    "codex": Path(".codex") / "skills" / "cfg",
    "cursor": Path(".cursor") / "skills" / "cfg",
}

DEFAULT_CONFIG_CANDIDATES = (
    "experiment.yaml",
    "experiment.yml",
    "config.yaml",
    "config.yml",
    "config.json",
    "config.toml",
    "settings.yaml",
    "settings.json",
    "config.ini",
)

DEFAULT_ENTRY_CANDIDATES = (
    "train.py",
    "main.py",
    "app.py",
    "run.py",
)


def _log(msg: str, *, verbose: bool = False, quiet: bool = False) -> None:
    if verbose and not quiet:
        print(f"[cfg] {msg}", file=sys.stderr)


def _pick_verdict(score: int) -> tuple[str, str]:
    for threshold, title, quip in VERDICT_TIERS:
        if score >= threshold:
            return title, quip
    return VERDICT_TIERS[-1][1], VERDICT_TIERS[-1][2]


def _find_example_dir(name: str) -> Path | None:
    candidates = [Path.cwd() / "examples" / name]
    for parent in SCRIPT_DIR.parents:
        candidates.append(parent / "examples" / name)
        candidates.append(parent / "gh" / "examples" / name)
    for cand in candidates:
        if cand.is_dir():
            return cand.resolve()
    return None


def _find_skill_source() -> Path | None:
    candidates = [
        Path.cwd() / "skills" / "cfg",
        Path.cwd() / "skill",
    ]
    for parent in SCRIPT_DIR.parents:
        candidates.append(parent / "skills" / "cfg")
        candidates.append(parent / "skill")
    for cand in candidates:
        if (cand / "SKILL.md").is_file():
            return cand.resolve()
    return None


def _load_cli_config(config_path: str | None) -> dict[str, Any]:
    if not config_path:
        return {}
    p = Path(config_path)
    if not p.is_file():
        raise FileNotFoundError(f"CLI config file not found: {p}")
    data = json.loads(p.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("CLI config file must contain a JSON object.")
    return data


def _resolve_target_paths(
    target: str | None,
    config_file: str | None,
    entry: str | None,
) -> tuple[Path, Path, Path]:
    explicit_target = target is not None
    base = Path(target).resolve() if target else Path.cwd().resolve()
    if base.is_file():
        base = base.parent

    if config_file:
        cfg_path = Path(config_file).resolve()
    else:
        cfg_path = None
        search_base = Path(entry).resolve().parent if (not explicit_target and entry) else base
        for cand in DEFAULT_CONFIG_CANDIDATES:
            p = search_base / cand
            if p.is_file():
                cfg_path = p.resolve()
                break
        if cfg_path is None:
            raise FileNotFoundError(f"No config file found in {search_base}. Pass --config-file explicitly.")

    if entry:
        entry_path = Path(entry).resolve()
    else:
        entry_path = None
        search_base = cfg_path.parent if not explicit_target else base
        for cand in DEFAULT_ENTRY_CANDIDATES:
            p = search_base / cand
            if p.is_file():
                entry_path = p.resolve()
                break
        if entry_path is None:
            raise FileNotFoundError(f"No Python entrypoint found in {search_base}. Pass --entry explicitly.")

    if explicit_target:
        root = base
        try:
            entry_path.relative_to(root)
        except ValueError:
            root = entry_path.parent
    else:
        root = entry_path.parent
        # If config sits one directory above/inside entry's project folder (e.g. configs/exp.yaml + src/train.py)
        if cfg_path.parent != root:
            parent = entry_path.parent.parent
            try:
                cfg_path.relative_to(parent)
                root = parent
            except ValueError:
                pass
    return cfg_path, entry_path, root


def _write_or_print(text: str, output_path: str | None, *, dry_run: bool = False) -> None:
    if output_path:
        if dry_run:
            print(f"[dry-run] Would write {len(text)} bytes to {output_path}")
            return
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="\n")
        print(f"Wrote report to {out}")
    else:
        sys.stdout.write(text)


def _format_report(report: AuditReport, fmt: str, *, verbose: bool = False, quiet: bool = False) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return render_json(report)
    if fmt == "markdown":
        return render_markdown(report)
    if fmt == "html":
        return render_html(report)
    if fmt == "sarif":
        return render_sarif(report)
    return render_terminal(report, verbose=verbose, quiet=quiet)


def _build_audit_report(
    cfg_path: Path,
    entry_path: Path,
    project_root: Path,
    *,
    smoke_cmd: str | None = None,
    do_perturb: bool = False,
    keys: list[str] | None = None,
    timeout: float = 15.0,
    verbose: bool = False,
    quiet: bool = False,
) -> AuditReport:
    _log(f"Case opened. Parsing config {cfg_path.name} without trusting a word of it...", verbose=verbose, quiet=quiet)
    parsed_cfg = parse_config_file(cfg_path)

    _log(f"Interrogating AST wiring starting at {entry_path.name}...", verbose=verbose, quiet=quiet)
    analysis, lineage, findings, score = analyze_static_wiring(parsed_cfg, entry_path, project_root)

    smoke_summary: dict[str, Any] = {"ran": False}
    if smoke_cmd:
        _log(f"Deploying runtime wiretap in isolated temp copy: {smoke_cmd}", verbose=verbose, quiet=quiet)
        smoke_res = run_smoke_trace(project_root, smoke_cmd, timeout=timeout)
        apply_smoke_to_lineage(lineage, parsed_cfg, smoke_res)
        smoke_summary = smoke_res.to_dict()

    perturb_summary: dict[str, Any] = {"ran": False}
    if do_perturb and smoke_cmd:
        _log("Running one-key-at-a-time perturbation polygraph...", verbose=verbose, quiet=quiet)
        pert = run_perturbation_check(project_root, parsed_cfg, smoke_cmd, keys=keys, timeout=timeout)
        score = apply_perturb_to_report(lineage, findings, parsed_cfg, pert)
        perturb_summary = pert.to_dict()

    verdict, verdict_quip = _pick_verdict(score)
    schema_dc = generate_dataclass_schema(parsed_cfg)
    schema_pyd = generate_pydantic_schema(parsed_cfg)
    repair_diff = generate_wiring_repair_diff(parsed_cfg, findings, project_root)

    return AuditReport(
        config_file=str(cfg_path),
        entry_file=str(entry_path),
        files_inspected=analysis.files_inspected,
        score=score,
        verdict=verdict,
        verdict_quip=verdict_quip,
        lineage=lineage,
        findings=findings,
        smoke_summary=smoke_summary,
        perturb_summary=perturb_summary,
        schema_dataclass=schema_dc,
        schema_pydantic=schema_pyd,
        repair_diff=repair_diff,
        warnings=parsed_cfg.warnings + analysis.warnings,
    )


def _add_common_flags(p: argparse.ArgumentParser, *, is_subparser: bool = False) -> None:
    sup = argparse.SUPPRESS
    p.add_argument("--config-file", metavar="FILE", default=sup if is_subparser else None, help="Path to YAML/JSON/TOML/INI config file.")
    p.add_argument("--entry", metavar="FILE", default=sup if is_subparser else None, help="Path to Python entrypoint file.")
    p.add_argument("--smoke-cmd", metavar="CMD", default=sup if is_subparser else None, help="Opt-in bounded command for runtime trace or perturbation.")
    p.add_argument("--keys", metavar="K1,K2", default=sup if is_subparser else None, help="Comma-separated config keys to perturb.")
    p.add_argument("--timeout", type=float, default=sup if is_subparser else 15.0, help="Timeout in seconds for smoke/perturb subprocesses (default: 15.0).")
    p.add_argument("--fail-on-dead", action="store_true", default=sup if is_subparser else False, help="Exit with code 1 if any FAIL finding (dead, typo, shadowed, or placebo key) is found.")
    p.add_argument("--config", metavar="FILE", default=sup if is_subparser else None, help="Path to cfg JSON settings file.")
    p.add_argument("--output", "-o", metavar="FILE", default=sup if is_subparser else None, help="Write report output to a file instead of stdout.")
    p.add_argument(
        "--format",
        "-f",
        choices=["terminal", "json", "markdown", "html", "sarif"],
        default=sup if is_subparser else "terminal",
        help="Output format (default: terminal).",
    )
    p.add_argument("--verbose", "-v", action="store_true", default=sup if is_subparser else False, help="Print detective commentary and repair diffs.")
    p.add_argument("--quiet", "-q", action="store_true", default=sup if is_subparser else False, help="Print only the compact score and status counts.")
    p.add_argument("--dry-run", action="store_true", default=sup if is_subparser else False, help="Preview actions or outputs without writing files.")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=ALIAS,
        description=(
            f"{PROJECT_NAME} v{VERSION} — Your YAML made promises your Python never kept. "
            "Detects dead keys, typo suspects, default clashes, and hardcoded shadowing."
        ),
    )
    parser.add_argument("--version", action="version", version=f"{PROJECT_NAME} ({ALIAS}) {VERSION}")
    _add_common_flags(parser, is_subparser=False)

    sub_common = argparse.ArgumentParser(add_help=False)
    _add_common_flags(sub_common, is_subparser=True)

    sub = parser.add_subparsers(dest="command", required=True)

    p_audit = sub.add_parser("audit", parents=[sub_common], help="Run static AST wiring audit (plus optional --smoke-cmd wiretap).")
    p_audit.add_argument("target", nargs="?", default=None, help="Project directory (default: current directory or --entry parent).")

    p_trace = sub.add_parser("trace", parents=[sub_common], help="Run bounded runtime wiretap trace in an isolated temp copy.")
    p_trace.add_argument("target", nargs="?", default=None, help="Project directory (default: current directory or --entry parent).")

    p_perturb = sub.add_parser("perturb", parents=[sub_common], help="Perturb one safe key at a time in isolated temp copies to check sensitivity.")
    p_perturb.add_argument("target", nargs="?", default=None, help="Project directory (default: current directory or --entry parent).")

    p_schema = sub.add_parser("schema-gen", parents=[sub_common], help="Generate strict dataclass / Pydantic schema and non-mutating repair diff.")
    p_schema.add_argument("target", nargs="?", default=None, help="Project directory (default: current directory or --entry parent).")
    p_schema.add_argument("--style", choices=["dataclass", "pydantic", "both"], default="both", help="Schema style to emit (default: both).")

    sub.add_parser("demo", parents=[sub_common], help="Run an offline end-to-end showcase against bundled examples/placebo-trainer.")

    p_host = sub.add_parser("install-host", parents=[sub_common], help="Copy portable /cfg skill into Claude, Antigravity, Codex, or Cursor.")
    p_host.add_argument("host", choices=sorted(HOST_TARGETS.keys()), help="Target AI host platform.")
    p_host.add_argument("--workspace", default=".", help="Target workspace directory (default: .).")

    sub.add_parser("doctor", parents=[sub_common], help="Check Python version, optional adapters (PyYAML/Pydantic), and bundled fixtures.")

    return parser


def _default_smoke_cmd(entry_path: Path, cfg_path: Path, root: Path) -> str:
    try:
        rel_entry = entry_path.relative_to(root).as_posix()
    except ValueError:
        rel_entry = str(entry_path)
    try:
        rel_cfg = cfg_path.relative_to(root).as_posix()
    except ValueError:
        rel_cfg = str(cfg_path)
    return f"python {rel_entry} --config {rel_cfg}"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        cli_cfg = _load_cli_config(args.config)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    fmt = args.format if args.format != "terminal" else cli_cfg.get("format", args.format)
    output_path = args.output or cli_cfg.get("output")
    timeout = float(args.timeout if args.timeout != 15.0 else cli_cfg.get("timeout", args.timeout))
    fail_on_dead = bool(args.fail_on_dead or cli_cfg.get("fail_on_dead", False))
    verbose = bool(args.verbose or cli_cfg.get("verbose", False))
    quiet = bool(args.quiet or cli_cfg.get("quiet", False))
    dry_run = bool(args.dry_run)
    raw_keys = args.keys or cli_cfg.get("keys")
    keys_list = [k.strip() for k in raw_keys.split(",") if k.strip()] if isinstance(raw_keys, str) else raw_keys

    if args.command == "doctor":
        has_yaml = importlib.util.find_spec("yaml") is not None
        has_pyd = importlib.util.find_spec("pydantic") is not None
        placebo_dir = _find_example_dir("placebo-trainer")
        clean_dir = _find_example_dir("clean_trainer")
        skill_src = _find_skill_source()
        payload = {
            "tool": PROJECT_NAME,
            "alias": ALIAS,
            "version": VERSION,
            "python": platform.python_version(),
            "platform": platform.system(),
            "optional_adapters": {"pyyaml": has_yaml, "pydantic": has_pyd},
            "fixtures": {
                "placebo_trainer": str(placebo_dir) if placebo_dir else None,
                "clean_trainer": str(clean_dir) if clean_dir else None,
            },
            "skill_source": str(skill_src) if skill_src else None,
            "status": "READY" if (placebo_dir and clean_dir) else "DEGRADED",
        }
        if fmt == "json":
            _write_or_print(json.dumps(payload, indent=2) + "\n", output_path, dry_run=dry_run)
        else:
            lines = [
                f"{PROJECT_NAME} ({ALIAS} v{VERSION}) — Doctor Check",
                f"  Python          : {payload['python']} ({payload['platform']})",
                f"  PyYAML adapter  : {'installed' if has_yaml else 'not installed (using zero-dep YAML subset parser)'}",
                f"  Pydantic adapter: {'installed' if has_pyd else 'not installed (using zero-dep dataclass schema)'}",
                f"  Placebo fixture : {payload['fixtures']['placebo_trainer'] or 'MISSING'}",
                f"  Clean fixture   : {payload['fixtures']['clean_trainer'] or 'MISSING'}",
                f"  Skill source    : {payload['skill_source'] or 'MISSING'}",
                f"  Status          : {payload['status']}",
            ]
            _write_or_print("\n".join(lines) + "\n", output_path, dry_run=dry_run)
        return 0

    if args.command == "install-host":
        src = _find_skill_source()
        if src is None:
            print("Error: Could not locate bundled skills/cfg/SKILL.md.", file=sys.stderr)
            return 2
        dest = Path(args.workspace).resolve() / HOST_TARGETS[args.host]
        if dry_run:
            print(f"[dry-run] Would install /cfg skill from {src} to {dest}")
            return 0
        if dest.exists():
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dest)
        print(f"Installed /cfg skill for {args.host} at {dest}")
        return 0

    if args.command == "demo":
        demo_dir = _find_example_dir("placebo-trainer")
        if demo_dir is None:
            print("Error: Bundled examples/placebo-trainer fixture not found.", file=sys.stderr)
            return 2
        cfg_path = demo_dir / "experiment.yaml"
        entry_path = demo_dir / "train.py"
        smoke_cmd = _default_smoke_cmd(entry_path, cfg_path, demo_dir)
        report = _build_audit_report(
            cfg_path,
            entry_path,
            demo_dir,
            smoke_cmd=smoke_cmd,
            do_perturb=True,
            keys=keys_list,
            timeout=timeout,
            verbose=verbose,
            quiet=quiet,
        )
        rendered = _format_report(report, fmt, verbose=verbose, quiet=quiet)
        _write_or_print(rendered, output_path, dry_run=dry_run)
        if fail_on_dead and any(f.status == STATUS_FAIL for f in report.findings):
            return 1
        return 0

    # Target-based commands: audit, trace, perturb, schema-gen
    try:
        cfg_path, entry_path, project_root = _resolve_target_paths(
            getattr(args, "target", "."),
            args.config_file or cli_cfg.get("config_file"),
            args.entry or cli_cfg.get("entry"),
        )
    except FileNotFoundError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.command == "schema-gen":
        parsed_cfg = parse_config_file(cfg_path)
        _, _, findings, _ = analyze_static_wiring(parsed_cfg, entry_path, project_root)
        blocks: list[str] = []
        if args.style in ("dataclass", "both"):
            blocks.append("# === Strict Dataclass Schema ===\n" + generate_dataclass_schema(parsed_cfg))
        if args.style in ("pydantic", "both"):
            blocks.append("# === Strict Pydantic BaseModel Schema ===\n" + generate_pydantic_schema(parsed_cfg))
        blocks.append("# === Proposed Non-Mutating Wiring Repair Diff ===\n" + generate_wiring_repair_diff(parsed_cfg, findings, project_root))
        out_text = "\n".join(blocks)
        if fmt == "json":
            out_text = json.dumps(
                {
                    "config_file": str(cfg_path),
                    "dataclass": generate_dataclass_schema(parsed_cfg),
                    "pydantic": generate_pydantic_schema(parsed_cfg),
                    "repair_diff": generate_wiring_repair_diff(parsed_cfg, findings, project_root),
                },
                indent=2,
            ) + "\n"
        _write_or_print(out_text, output_path, dry_run=dry_run)
        return 0

    smoke_cmd = args.smoke_cmd or cli_cfg.get("smoke_cmd")
    do_perturb = False
    if args.command == "trace":
        if not smoke_cmd:
            smoke_cmd = _default_smoke_cmd(entry_path, cfg_path, project_root)
    elif args.command == "perturb":
        do_perturb = True
        if not smoke_cmd:
            smoke_cmd = _default_smoke_cmd(entry_path, cfg_path, project_root)

    report = _build_audit_report(
        cfg_path,
        entry_path,
        project_root,
        smoke_cmd=smoke_cmd,
        do_perturb=do_perturb,
        keys=keys_list,
        timeout=timeout,
        verbose=verbose,
        quiet=quiet,
    )
    rendered = _format_report(report, fmt, verbose=verbose, quiet=quiet)
    _write_or_print(rendered, output_path, dry_run=dry_run)

    if fail_on_dead and any(f.status == STATUS_FAIL for f in report.findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
