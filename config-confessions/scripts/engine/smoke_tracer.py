"""Config Confessions — Opt-in bounded runtime wiretap in an isolated temp workspace."""

from __future__ import annotations

import ast
import json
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
    SMOKE_OBSERVED,
    SMOKE_UNKNOWN,
    SMOKE_UNOBSERVED,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_UNKNOWN,
    STATUS_WARNING,
    ParameterLineage,
    ParsedConfig,
)
from .static_wiring import IGNORED_DIRS

WIRETAP_MODULE = '''"""Runtime wiretap helper injected only inside isolated temp workspace."""
import atexit
import json
import os
import sys

_LOG_PATH = os.environ.get("CFG_WIRETAP_LOG", "")
_ROOT_DIR = os.path.abspath(os.environ.get("CFG_WIRETAP_ROOT", "."))
_EVENTS = []


def _record(key: str, loc: str) -> None:
    if isinstance(key, str):
        _EVENTS.append({"key": key, "loc": loc})


def _caller_loc() -> str:
    try:
        frame = sys._getframe(2)
        while frame:
            fn = os.path.abspath(frame.f_code.co_filename)
            if fn.startswith(_ROOT_DIR) and not fn.endswith("_cfg_wiretap.py") and not fn.endswith("sitecustomize.py"):
                rel = os.path.relpath(fn, _ROOT_DIR).replace("\\\\", "/")
                return f"{rel}:{frame.f_lineno}"
            frame = frame.f_back
    except Exception:
        pass
    return "runtime:0"


def sub(obj, key, loc):
    if isinstance(obj, dict) and isinstance(key, str):
        _record(key, loc)
    return obj[key]


def get(obj, key, loc, *args, **kwargs):
    if isinstance(obj, dict) and isinstance(key, str):
        _record(key, loc)
    return obj.get(key, *args, **kwargs)


def attr(obj, name, loc):
    _record(name, loc)
    return getattr(obj, name)


class TrackedConfigDict(dict):
    def __init__(self, data, prefix=""):
        super().__init__()
        self._prefix = prefix
        for k, v in data.items():
            full = f"{prefix}.{k}" if prefix else str(k)
            if isinstance(v, dict):
                super().__setitem__(k, TrackedConfigDict(v, full))
            else:
                super().__setitem__(k, v)

    def __getitem__(self, key):
        full = f"{self._prefix}.{key}" if self._prefix else str(key)
        _record(full, _caller_loc())
        return super().__getitem__(key)

    def get(self, key, default=None):
        full = f"{self._prefix}.{key}" if self._prefix else str(key)
        _record(full, _caller_loc())
        return super().get(key, default)


class TrackedNamespace:
    def __init__(self, ns):
        object.__setattr__(self, "_ns", ns)

    def __getattr__(self, name):
        _record(name, _caller_loc())
        return getattr(object.__getattribute__(self, "_ns"), name)

    def __setattr__(self, name, value):
        setattr(object.__getattribute__(self, "_ns"), name, value)

    def __repr__(self):
        return repr(object.__getattribute__(self, "_ns"))


def _flush():
    if not _LOG_PATH:
        return
    try:
        with open(_LOG_PATH, "w", encoding="utf-8") as fh:
            json.dump(_EVENTS, fh)
    except Exception:
        pass


atexit.register(_flush)
'''

SITECUSTOMIZE_CODE = '''"""Hook stdlib config/CLI loaders inside isolated temp smoke run."""
import argparse
import json
import os
import _cfg_wiretap

_orig_json_load = json.load
_orig_parse_args = argparse.ArgumentParser.parse_args


def _wrapped_json_load(fp, *args, **kwargs):
    data = _orig_json_load(fp, *args, **kwargs)
    if isinstance(data, dict):
        return _cfg_wiretap.TrackedConfigDict(data)
    return data


def _wrapped_parse_args(self, args=None, namespace=None):
    ns = _orig_parse_args(self, args=args, namespace=namespace)
    return _cfg_wiretap.TrackedNamespace(ns)


json.load = _wrapped_json_load
argparse.ArgumentParser.parse_args = _wrapped_parse_args

try:
    import tomllib
    _orig_toml_load = tomllib.load

    def _wrapped_toml_load(fp, *args, **kwargs):
        data = _orig_toml_load(fp, *args, **kwargs)
        if isinstance(data, dict):
            return _cfg_wiretap.TrackedConfigDict(data)
        return data

    tomllib.load = _wrapped_toml_load
except Exception:
    pass

try:
    import yaml
    _orig_safe_load = yaml.safe_load

    def _wrapped_safe_load(stream):
        data = _orig_safe_load(stream)
        if isinstance(data, dict):
            return _cfg_wiretap.TrackedConfigDict(data)
        return data

    yaml.safe_load = _wrapped_safe_load
except Exception:
    pass
'''


class _ReadProbeTransformer(ast.NodeTransformer):
    """Instrument dict subscript / .get() / config-arg attribute reads inside temp copy only."""

    def __init__(self, rel_file: str) -> None:
        self.rel_file = rel_file

    def visit_Call(self, node: ast.Call) -> ast.AST:
        # Handle obj.get("key", ...) before visiting children inside func
        if (
            isinstance(node.func, ast.Attribute)
            and node.func.attr == "get"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            key_str = node.args[0].value
            obj = self.visit(node.func.value)
            visited_rest = [self.visit(a) for a in node.args[1:]]
            visited_kw = [ast.keyword(arg=kw.arg, value=self.visit(kw.value)) for kw in node.keywords]
            loc = f"{self.rel_file}:{node.lineno}"
            return ast.Call(
                func=ast.Attribute(value=ast.Name(id="_cfg_wiretap", ctx=ast.Load()), attr="get", ctx=ast.Load()),
                args=[obj, ast.Constant(value=key_str), ast.Constant(value=loc), *visited_rest],
                keywords=visited_kw,
            )
        return self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> ast.AST:
        if (
            isinstance(node.ctx, ast.Load)
            and isinstance(node.slice, ast.Constant)
            and isinstance(node.slice.value, str)
        ):
            target_txt = ast.unparse(node.value) if hasattr(ast, "unparse") else ""
            if "environ" not in target_txt:
                key_str = node.slice.value
                obj = self.visit(node.value)
                loc = f"{self.rel_file}:{node.lineno}"
                return ast.Call(
                    func=ast.Attribute(value=ast.Name(id="_cfg_wiretap", ctx=ast.Load()), attr="sub", ctx=ast.Load()),
                    args=[obj, ast.Constant(value=key_str), ast.Constant(value=loc)],
                    keywords=[],
                )
        return self.generic_visit(node)


def _instrument_temp_python_files(temp_root: Path) -> None:
    """Safely rewrite Python files inside temp_root to log exact file:line config reads."""
    for py_file in temp_root.rglob("*.py"):
        if any(part in IGNORED_DIRS for part in py_file.parts):
            continue
        if py_file.name in ("_cfg_wiretap.py", "sitecustomize.py"):
            continue
        try:
            src = py_file.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(py_file))
        except (SyntaxError, UnicodeDecodeError):
            continue

        rel = str(py_file.relative_to(temp_root)).replace("\\", "/")
        new_tree = _ReadProbeTransformer(rel).visit(tree)
        # Preserve future imports at the top
        import_node = ast.Import(names=[ast.alias(name="_cfg_wiretap", asname=None)])
        insert_idx = 0
        for idx, stmt in enumerate(new_tree.body):
            if idx == 0 and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                insert_idx = 1
                continue
            if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__":
                insert_idx = idx + 1
                continue
            break
        new_tree.body.insert(insert_idx, import_node)
        ast.fix_missing_locations(new_tree)
        try:
            py_file.write_text(ast.unparse(new_tree) + "\n", encoding="utf-8")
        except Exception:
            pass


@dataclass
class SmokeTraceResult:
    ran: bool
    command: str
    returncode: int | None = None
    timed_out: bool = False
    observed_sites: dict[str, list[str]] = field(default_factory=dict)
    stdout: str = ""
    stderr: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "ran": self.ran,
            "command": self.command,
            "returncode": self.returncode,
            "timed_out": self.timed_out,
            "observed_keys_count": len(self.observed_sites),
            "observed_sites": self.observed_sites,
            "error": self.error,
        }


def _rewrite_cmd_for_current_python(cmd_parts: list[str]) -> list[str]:
    if cmd_parts and cmd_parts[0] in ("python", "python3"):
        return [sys.executable, *cmd_parts[1:]]
    return cmd_parts


def run_smoke_trace(
    project_root: str | Path,
    smoke_cmd: str,
    timeout: float = 15.0,
) -> SmokeTraceResult:
    """Execute smoke_cmd inside an isolated temp copy with runtime config read wiretapping."""
    src_root = Path(project_root).resolve()
    if not src_root.is_dir():
        return SmokeTraceResult(ran=False, command=smoke_cmd, error=f"Project root not found: {src_root}")

    with tempfile.TemporaryDirectory(prefix="cfg-smoke-") as tmp:
        tmp_path = Path(tmp)
        work_dir = tmp_path / "workspace"
        shutil.copytree(
            src_root,
            work_dir,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".venv", "venv", "node_modules"),
        )
        _instrument_temp_python_files(work_dir)

        hook_dir = tmp_path / "_hooks"
        hook_dir.mkdir(parents=True, exist_ok=True)
        (hook_dir / "_cfg_wiretap.py").write_text(WIRETAP_MODULE, encoding="utf-8")
        (hook_dir / "sitecustomize.py").write_text(SITECUSTOMIZE_CODE, encoding="utf-8")

        log_path = tmp_path / "trace.json"
        env = os.environ.copy()
        existing_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = str(hook_dir) + (os.pathsep + existing_pp if existing_pp else "")
        env["CFG_WIRETAP_LOG"] = str(log_path)
        env["CFG_WIRETAP_ROOT"] = str(work_dir)

        cmd_parts = _rewrite_cmd_for_current_python(shlex.split(smoke_cmd, posix=(os.name != "nt")))
        try:
            proc = subprocess.run(
                cmd_parts,
                cwd=str(work_dir),
                env=env,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return SmokeTraceResult(
                ran=True,
                command=smoke_cmd,
                timed_out=True,
                stdout=(exc.stdout or "") if isinstance(exc.stdout, str) else "",
                stderr=(exc.stderr or "") if isinstance(exc.stderr, str) else "",
                error=f"Smoke command timed out after {timeout}s.",
            )
        except Exception as exc:
            return SmokeTraceResult(ran=False, command=smoke_cmd, error=str(exc))

        observed: dict[str, list[str]] = {}
        if log_path.is_file():
            try:
                events = json.loads(log_path.read_text(encoding="utf-8"))
                for ev in events:
                    k = str(ev.get("key", ""))
                    loc = str(ev.get("loc", ""))
                    if k and loc:
                        locs = observed.setdefault(k, [])
                        if loc not in locs:
                            locs.append(loc)
            except Exception as exc:
                return SmokeTraceResult(
                    ran=True,
                    command=smoke_cmd,
                    returncode=proc.returncode,
                    stdout=proc.stdout,
                    stderr=proc.stderr,
                    error=f"Failed to read trace log: {exc}",
                )

        err_msg = ""
        if proc.returncode != 0:
            err_msg = f"Smoke command exited with status {proc.returncode}."

        return SmokeTraceResult(
            ran=True,
            command=smoke_cmd,
            returncode=proc.returncode,
            observed_sites=observed,
            stdout=proc.stdout,
            stderr=proc.stderr,
            error=err_msg,
        )


def apply_smoke_to_lineage(
    lineage: list[ParameterLineage],
    parsed_cfg: ParsedConfig,
    smoke: SmokeTraceResult,
) -> None:
    """Merge runtime smoke observations into ParameterLineage rows."""
    if not smoke.ran:
        return
    if smoke.timed_out or (smoke.returncode not in (0, None) and not smoke.observed_sites):
        for item in lineage:
            item.smoke_status = SMOKE_UNKNOWN
            if item.status == STATUS_PASS:
                item.status = STATUS_UNKNOWN
        return

    for item in lineage:
        leaf = item.key.split(".")[-1]
        matched_locs: list[str] = []
        for candidate in (item.key, leaf):
            for loc in smoke.observed_sites.get(candidate, []):
                if loc not in matched_locs:
                    matched_locs.append(loc)
        if matched_locs:
            item.smoke_status = SMOKE_OBSERVED
            item.smoke_sites = matched_locs
        else:
            item.smoke_status = SMOKE_UNOBSERVED
            if item.status == STATUS_PASS:
                # Static read exists, but smoke run did not hit that code path
                item.status = STATUS_UNKNOWN
            elif item.status not in (STATUS_FAIL, STATUS_WARNING):
                item.status = STATUS_UNKNOWN
