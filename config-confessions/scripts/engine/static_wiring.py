"""Config Confessions — Python AST static wiring analyzer."""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .models import (
    DETECTIVE_QUIPS,
    FINDING_PENALTIES,
    FINDING_SEVERITY,
    STATUS_FAIL,
    STATUS_PASS,
    STATUS_WARNING,
    CliFlag,
    EnvRead,
    Finding,
    ParameterLineage,
    ParsedConfig,
    ReadSite,
    SchemaField,
    ShadowEvent,
)
from .parsers import format_value

CONFIG_LIKE_NAMES = {
    "cfg",
    "conf",
    "config",
    "configs",
    "args",
    "opts",
    "options",
    "params",
    "hparams",
    "settings",
    "train_cfg",
    "model_cfg",
    "data_cfg",
    "run_cfg",
}

IGNORED_ATTR_NAMES = {
    "get",
    "items",
    "keys",
    "values",
    "copy",
    "update",
    "setdefault",
    "pop",
    "clear",
    "append",
    "extend",
    "format",
    "strip",
    "split",
    "join",
    "lower",
    "upper",
    "encode",
    "decode",
    "read_text",
    "write_text",
    "resolve",
    "exists",
    "is_file",
    "is_dir",
    "parent",
    "name",
    "stem",
    "suffix",
    "__dict__",
}

IGNORED_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", ".pytest_cache", ".mypy_cache"}


def levenshtein(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[-1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def _const_value(node: ast.AST | None) -> tuple[bool, Any]:
    """Extract a Python literal if node is a safe constant/unary/collection literal."""
    if node is None:
        return False, None
    if isinstance(node, ast.Constant):
        return True, node.value
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant):
        if isinstance(node.operand.value, (int, float)):
            return True, -node.operand.value
    if isinstance(node, (ast.List, ast.Tuple)):
        vals = []
        for elt in node.elts:
            ok, v = _const_value(elt)
            if not ok:
                return False, None
            vals.append(v)
        return True, vals if isinstance(node, ast.List) else tuple(vals)
    return False, None


ROOT_PARSER_CTX: dict[str, Any] = {"kind": "parser", "path": (), "group": ""}


def _resolve_argparse_ctx(node: ast.AST, ctx_vars: dict[str, dict[str, Any]]) -> dict[str, Any] | None:
    """Resolve which argparse parser / subparsers action / group an expression refers to.

    Contexts are dicts with `kind` ("parser" or "subparsers"), `path` (tuple of subcommand names)
    and `group` (argument group label, "" when the flag sits directly on the parser).
    """
    if isinstance(node, ast.Name):
        return ctx_vars.get(node.id)
    if not isinstance(node, ast.Call):
        return None
    func = node.func
    fname = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
    if fname == "ArgumentParser":
        return dict(ROOT_PARSER_CTX)
    if not isinstance(func, ast.Attribute):
        return None
    recv = _resolve_argparse_ctx(func.value, ctx_vars)
    if fname == "add_subparsers":
        if recv is None or recv["kind"] == "parser":
            path = recv["path"] if recv else ()
            return {"kind": "subparsers", "path": path, "group": ""}
        return None
    if fname == "add_parser":
        if recv is not None and recv["kind"] == "subparsers" and node.args:
            ok, name = _const_value(node.args[0])
            if ok and isinstance(name, str):
                return {"kind": "parser", "path": (*recv["path"], name), "group": ""}
        return None
    if fname in ("add_mutually_exclusive_group", "add_argument_group"):
        base = recv if recv is not None and recv["kind"] == "parser" else ROOT_PARSER_CTX
        if fname == "add_mutually_exclusive_group":
            label = "mutually exclusive group"
        else:
            title = None
            if node.args:
                ok, tv = _const_value(node.args[0])
                title = tv if ok and isinstance(tv, str) else None
            for kw in node.keywords:
                if kw.arg == "title":
                    ok, tv = _const_value(kw.value)
                    title = tv if ok and isinstance(tv, str) else title
            label = f"argument group '{title}'" if title else "argument group"
        group = f"{base['group']} > {label}" if base["group"] else label
        return {"kind": "parser", "path": base["path"], "group": group}
    return None


def _argparse_receiver_contexts(tree: ast.AST) -> dict[int, dict[str, Any] | None]:
    """Map each add_argument() / set_defaults() call to the context of its receiver.

    Variables are tracked per scope in source order: a function sees the names of the enclosing
    scope except those it takes as parameters, and its own names do not leak to other functions.
    """
    contexts: dict[int, dict[str, Any] | None] = {}
    scopes: list[tuple[ast.AST, dict[str, dict[str, Any]]]] = [(tree, {})]

    def visit(node: ast.AST, env: dict[str, dict[str, Any]]) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            # Queued, so the body also sees names the enclosing scope assigns later
            scopes.append((node, env))
            return
        for child in ast.iter_child_nodes(node):
            visit(child, env)
        if isinstance(node, (ast.Assign, ast.AnnAssign)) and node.value is not None:
            ctx = _resolve_argparse_ctx(node.value, env)
            for tgt in node.targets if isinstance(node, ast.Assign) else [node.target]:
                if isinstance(tgt, ast.Name):
                    if ctx is not None:
                        env[tgt.id] = ctx
                    else:
                        env.pop(tgt.id, None)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in ("add_argument", "set_defaults"):
                contexts[id(node)] = _resolve_argparse_ctx(node.func.value, env)

    for scope, outer in scopes:  # grows while iterating
        env = dict(outer)
        if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = scope.args
            for arg in (*a.posonlyargs, *a.args, *a.kwonlyargs, a.vararg, a.kwarg):
                if arg is not None:
                    env.pop(arg.arg, None)
        for stmt in scope.body:  # type: ignore[attr-defined]
            visit(stmt, env)
    return contexts


def _is_config_like_root(name: str, extra_names: set[str]) -> bool:
    low = name.lower()
    if name in extra_names or low in CONFIG_LIKE_NAMES:
        return True
    return any(tok in low for tok in ("cfg", "conf", "config", "args", "hparam", "param", "setting"))


def _resolve_local_module(
    current_file: Path,
    project_root: Path,
    module: str | None,
    level: int,
) -> list[Path]:
    """Resolve an import statement to local .py files under project_root."""
    candidates: list[Path] = []
    if level > 0:
        base = current_file.parent
        for _ in range(level - 1):
            base = base.parent
        bases = [base]
    else:
        bases = [current_file.parent, project_root]

    if module:
        rel_parts = module.split(".")
        for b in bases:
            mod_py = b.joinpath(*rel_parts).with_suffix(".py")
            pkg_init = b.joinpath(*rel_parts, "__init__.py")
            if mod_py.is_file():
                candidates.append(mod_py.resolve())
            if pkg_init.is_file():
                candidates.append(pkg_init.resolve())
    return candidates


def collect_local_python_files(entry_path: Path, project_root: Path | None = None) -> list[Path]:
    """Follow local imports starting from entry_path within project_root."""
    entry = entry_path.resolve()
    root = (project_root or entry.parent).resolve()
    if not entry.is_file():
        return []

    visited: set[Path] = set()
    ordered: list[Path] = []
    queue: list[Path] = [entry]

    while queue:
        cur = queue.pop(0)
        if cur in visited or not cur.is_file():
            continue
        if any(part in IGNORED_DIRS for part in cur.parts):
            continue
        try:
            cur.relative_to(root)
        except ValueError:
            if cur != entry:
                continue
        visited.add(cur)
        ordered.append(cur)

        try:
            tree = ast.parse(cur.read_text(encoding="utf-8"), filename=str(cur))
        except (SyntaxError, UnicodeDecodeError):
            continue

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for p in _resolve_local_module(cur, root, alias.name, 0):
                        if p not in visited:
                            queue.append(p)
            elif isinstance(node, ast.ImportFrom):
                for p in _resolve_local_module(cur, root, node.module, node.level):
                    if p not in visited:
                        queue.append(p)
                if node.module and node.level >= 0:
                    for alias in node.names:
                        sub = f"{node.module}.{alias.name}"
                        for p in _resolve_local_module(cur, root, sub, node.level):
                            if p not in visited:
                                queue.append(p)
                elif node.module is None and node.level > 0:
                    for alias in node.names:
                        for p in _resolve_local_module(cur, root, alias.name, node.level):
                            if p not in visited:
                                queue.append(p)

    return ordered


@dataclass
class StaticAnalysis:
    files_inspected: list[str] = field(default_factory=list)
    cli_flags: list[CliFlag] = field(default_factory=list)
    schema_fields: list[SchemaField] = field(default_factory=list)
    env_reads: list[EnvRead] = field(default_factory=list)
    read_sites: list[ReadSite] = field(default_factory=list)
    shadow_events: list[ShadowEvent] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _extract_subscript_chain(node: ast.Subscript) -> tuple[str, list[str]] | None:
    """Extract (root_name, [key1, key2, ...]) from nested string subscripts like cfg['a']['b']."""
    keys: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Subscript):
        ok, kv = _const_value(cur.slice)
        if not ok or not isinstance(kv, str):
            return None
        keys.append(kv)
        cur = cur.value
    keys.reverse()
    if isinstance(cur, ast.Name):
        return cur.id, keys
    if isinstance(cur, ast.Attribute) and isinstance(cur.value, ast.Name):
        return cur.value.id, [cur.attr] + keys
    return None


def _extract_get_chain(node: ast.Call, aliases: dict[str, str]) -> tuple[str, list[str], bool, Any] | None:
    """Extract (root_name, [key1, ...], has_default, default_val) from cfg.get('a', {}).get('b', 0.1)."""
    if not (isinstance(node.func, ast.Attribute) and node.func.attr == "get"):
        return None
    if not node.args:
        return None
    ok_k, key = _const_value(node.args[0])
    if not ok_k or not isinstance(key, str):
        return None

    has_def = False
    def_val: Any = None
    if len(node.args) >= 2:
        ok_d, dv = _const_value(node.args[1])
        if ok_d and dv != {}:
            has_def = True
            def_val = dv
    for kw in node.keywords:
        if kw.arg == "default":
            ok_d, dv = _const_value(kw.value)
            if ok_d:
                has_def = True
                def_val = dv

    chain = [key]
    cur = node.func.value
    while isinstance(cur, ast.Call) and isinstance(cur.func, ast.Attribute) and cur.func.attr == "get" and cur.args:
        ok_pk, pk = _const_value(cur.args[0])
        if not ok_pk or not isinstance(pk, str):
            break
        chain.append(pk)
        cur = cur.func.value
    chain.reverse()

    if isinstance(cur, ast.Name):
        root = cur.id
        if root in aliases:
            prefix_parts = aliases[root].split(".")
            return root, prefix_parts + chain, has_def, def_val
        return root, chain, has_def, def_val
    if isinstance(cur, ast.Subscript):
        sub = _extract_subscript_chain(cur)
        if sub is not None:
            rname, pkeys = sub
            return rname, pkeys + chain, has_def, def_val
    if isinstance(cur, ast.Attribute) and isinstance(cur.value, ast.Name):
        return cur.value.id, [cur.attr] + chain, has_def, def_val
    return None


def _extract_attr_chain(node: ast.Attribute) -> tuple[str, list[str]] | None:
    attrs: list[str] = []
    cur: ast.AST = node
    while isinstance(cur, ast.Attribute):
        attrs.append(cur.attr)
        cur = cur.value
    attrs.reverse()
    if isinstance(cur, ast.Name):
        return cur.id, attrs
    return None


def _analyze_file(py_path: Path, analysis: StaticAnalysis, root_dir: Path) -> None:
    try:
        rel = str(py_path.relative_to(root_dir)).replace("\\", "/")
    except ValueError:
        rel = str(py_path).replace("\\", "/")
    analysis.files_inspected.append(rel)

    try:
        source = py_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(py_path))
    except (SyntaxError, UnicodeDecodeError) as exc:
        analysis.warnings.append(f"Could not parse {rel}: {exc}")
        return

    config_vars: set[str] = set()
    aliases: dict[str, str] = {}

    # Pre-scan class definitions for dataclass / BaseModel fields & argparse parse_args targets
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef):
            decs = [ast.unparse(d) if hasattr(ast, "unparse") else "" for d in node.decorator_list]
            bases = [ast.unparse(b) if hasattr(ast, "unparse") else "" for b in node.bases]
            is_schema = any("dataclass" in d for d in decs) or any(
                b in ("BaseModel", "pydantic.BaseModel", "TypedDict") or b.endswith(".BaseModel") for b in bases
            )
            if is_schema:
                for stmt in node.body:
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                        fname = stmt.target.id
                        ann = ast.unparse(stmt.annotation) if hasattr(ast, "unparse") else "Any"
                        has_def = False
                        def_val: Any = None
                        if stmt.value is not None:
                            ok, dv = _const_value(stmt.value)
                            if ok:
                                has_def = True
                                def_val = dv
                            elif isinstance(stmt.value, ast.Call):
                                for kw in stmt.value.keywords:
                                    if kw.arg == "default":
                                        ok2, dv2 = _const_value(kw.value)
                                        if ok2:
                                            has_def = True
                                            def_val = dv2
                        analysis.schema_fields.append(
                            SchemaField(
                                name=fname,
                                class_name=node.name,
                                annotation=ann,
                                default=def_val,
                                has_default=has_def,
                                file=rel,
                                line=stmt.lineno,
                            )
                        )
        elif isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            func_txt = ast.unparse(node.value.func) if hasattr(ast, "unparse") else ""
            if any(k in func_txt for k in ("parse_args", "load_config", "safe_load", "json.load", "tomllib.load")):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        config_vars.add(tgt.id)

    receiver_ctx = _argparse_receiver_contexts(tree)

    set_defaults_calls: list[tuple[dict[str, Any], str, Any, int]] = []
    file_flags: list[CliFlag] = []

    # Extract argparse flags and os.getenv
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            attr = node.func.attr
            if attr == "set_defaults":
                sd_ctx = receiver_ctx.get(id(node))
                if sd_ctx is not None and sd_ctx["kind"] == "parser":
                    for kw in node.keywords:
                        if kw.arg is None:
                            continue
                        ok, dv = _const_value(kw.value)
                        if ok:
                            set_defaults_calls.append((sd_ctx, kw.arg, dv, node.lineno))
            elif attr == "add_argument":
                flags: list[str] = []
                for arg in node.args:
                    ok, val = _const_value(arg)
                    if ok and isinstance(val, str) and val.startswith("-"):
                        flags.append(val)
                if flags:
                    dest = None
                    has_def = False
                    def_val = None
                    for kw in node.keywords:
                        if kw.arg == "dest":
                            ok, dv = _const_value(kw.value)
                            if ok and isinstance(dv, str):
                                dest = dv
                        elif kw.arg == "default":
                            ok, dv = _const_value(kw.value)
                            if ok and dv is not None:
                                has_def = True
                                def_val = dv
                    if dest is None:
                        long_flags = [f for f in flags if f.startswith("--")]
                        chosen = long_flags[0] if long_flags else flags[0]
                        dest = chosen.lstrip("-").replace("-", "_")
                    arg_ctx = receiver_ctx.get(id(node))
                    if arg_ctx is None or arg_ctx["kind"] != "parser":
                        arg_ctx = ROOT_PARSER_CTX
                    file_flags.append(
                        CliFlag(
                            name=dest,
                            flags=flags,
                            default=def_val,
                            has_default=has_def,
                            file=rel,
                            line=node.lineno,
                            subcommand=" ".join(arg_ctx["path"]),
                            group=arg_ctx["group"],
                        )
                    )
            elif attr in ("getenv", "get"):
                target_txt = ast.unparse(node.func.value) if hasattr(ast, "unparse") else ""
                if (attr == "getenv" and target_txt in ("os", "os.environ")) or (
                    attr == "get" and target_txt == "os.environ"
                ):
                    if node.args:
                        ok, env_name = _const_value(node.args[0])
                        if ok and isinstance(env_name, str):
                            def_val = None
                            if len(node.args) >= 2:
                                _, def_val = _const_value(node.args[1])
                            analysis.env_reads.append(
                                EnvRead(env_var=env_name, default=def_val, file=rel, line=node.lineno)
                            )

    # parser.set_defaults(dest=value) overrides the add_argument default for that (sub)parser
    file_flags.sort(key=lambda cf: cf.line)
    for sd_ctx, dest, dv, sd_line in sorted(set_defaults_calls, key=lambda t: t[3]):
        sub_path = " ".join(sd_ctx["path"])
        targets = [cf for cf in file_flags if cf.name == dest and cf.subcommand == sub_path]
        if targets:
            for cf in targets:
                cf.default = dv
                cf.has_default = dv is not None
                cf.default_source = "set_defaults"
                cf.line = sd_line
        else:
            file_flags.append(
                CliFlag(
                    name=dest,
                    flags=[],
                    default=dv,
                    has_default=dv is not None,
                    file=rel,
                    line=sd_line,
                    subcommand=sub_path,
                    default_source="set_defaults",
                )
            )
    analysis.cli_flags.extend(file_flags)

    # Walk scopes sequentially for reads, aliases, and shadow/overwrite bugs
    def scan_block(stmts: list[ast.stmt], var_sources: dict[str, tuple[str, str]], scope_cfg_vars: set[str]) -> None:
        for stmt in stmts:
            # Record reads inside this statement
            assigned_target: str | None = None
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
                assigned_target = stmt.targets[0].id
            elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                assigned_target = stmt.target.id

            # Detect alias assignment like train_cfg = cfg["training"] or cfg.get("training", {})
            if assigned_target and isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                if isinstance(stmt.value, ast.Subscript):
                    sub = _extract_subscript_chain(stmt.value)
                    if sub and _is_config_like_root(sub[0], scope_cfg_vars):
                        aliases[assigned_target] = ".".join(sub[1])
                        scope_cfg_vars.add(assigned_target)
                elif isinstance(stmt.value, ast.Call):
                    got = _extract_get_chain(stmt.value, aliases)
                    if got and _is_config_like_root(got[0], scope_cfg_vars) and not got[2]:
                        # Check if default was {} (section alias)
                        if (
                            len(stmt.value.args) >= 2
                            and isinstance(stmt.value.args[1], ast.Dict)
                            and not stmt.value.args[1].keys
                        ):
                            aliases[assigned_target] = ".".join(got[1])
                            scope_cfg_vars.add(assigned_target)

            # Collect read expressions inside the statement (excluding Call.func attributes)
            call_funcs: set[int] = set()
            store_nodes: set[int] = set()
            for subnode in ast.walk(stmt):
                if isinstance(subnode, ast.Call) and isinstance(subnode.func, ast.Attribute):
                    call_funcs.add(id(subnode.func))
                if isinstance(subnode, (ast.Assign, ast.AugAssign)):
                    targets = subnode.targets if isinstance(subnode, ast.Assign) else [subnode.target]
                    for t in targets:
                        if isinstance(t, (ast.Subscript, ast.Attribute)):
                            store_nodes.add(id(t))

            # Track direct config subscript overwrites: cfg["lr"] = 0.01
            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Subscript):
                        sub = _extract_subscript_chain(tgt)
                        if sub and _is_config_like_root(sub[0], scope_cfg_vars):
                            ok_c, cval = _const_value(stmt.value)
                            if ok_c:
                                key_str = ".".join(sub[1])
                                analysis.shadow_events.append(
                                    ShadowEvent(
                                        key=key_str,
                                        var_name=f"{sub[0]}[{key_str}]",
                                        read_site=f"{rel}:{stmt.lineno}",
                                        overwrite_site=f"{rel}:{stmt.lineno}",
                                        hardcoded_value=repr(cval),
                                        file=rel,
                                        line=stmt.lineno,
                                    )
                                )

            # Walk RHS / expressions for config reads (only immediate expressions, not nested block bodies)
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                expr_roots = [stmt.value] if stmt.value is not None else []
            elif isinstance(stmt, ast.If):
                expr_roots = [stmt.test]
            elif isinstance(stmt, ast.For):
                expr_roots = [stmt.iter]
            elif isinstance(stmt, ast.While):
                expr_roots = [stmt.test]
            elif isinstance(stmt, ast.With):
                expr_roots = [item.context_expr for item in stmt.items]
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Try)):
                expr_roots = []
            else:
                expr_roots = [stmt]

            for expr_root in expr_roots:
                # Track nested .get() outer nodes so we don't duplicate inner .get()
                handled_calls: set[int] = set()
                for subnode in ast.walk(expr_root):
                    if isinstance(subnode, ast.Call) and id(subnode) not in handled_calls:
                        got = _extract_get_chain(subnode, aliases)
                        if got and _is_config_like_root(got[0], scope_cfg_vars):
                            # Mark inner .get() calls handled
                            cur = subnode.func.value if isinstance(subnode.func, ast.Attribute) else None
                            while isinstance(cur, ast.Call):
                                handled_calls.add(id(cur))
                                cur = cur.func.value if isinstance(cur.func, ast.Attribute) else None
                            root_name, chain, has_def, def_val = got
                            full_key = ".".join(chain)
                            analysis.read_sites.append(
                                ReadSite(
                                    key=full_key,
                                    raw_expr=ast.unparse(subnode) if hasattr(ast, "unparse") else full_key,
                                    kind="get",
                                    default=def_val,
                                    has_default=has_def,
                                    file=rel,
                                    line=subnode.lineno,
                                    assigned_var=assigned_target,
                                )
                            )
                            if assigned_target and expr_root is subnode:
                                var_sources[assigned_target] = (full_key, f"{rel}:{subnode.lineno}")
                    elif isinstance(subnode, ast.Subscript) and id(subnode) not in store_nodes:
                        sub = _extract_subscript_chain(subnode)
                        if sub and _is_config_like_root(sub[0], scope_cfg_vars):
                            root_name, chain = sub
                            if root_name in aliases:
                                chain = aliases[root_name].split(".") + chain
                            full_key = ".".join(chain)
                            if root_name == "environ":
                                continue
                            analysis.read_sites.append(
                                ReadSite(
                                    key=full_key,
                                    raw_expr=ast.unparse(subnode) if hasattr(ast, "unparse") else full_key,
                                    kind="subscript",
                                    default=None,
                                    has_default=False,
                                    file=rel,
                                    line=subnode.lineno,
                                    assigned_var=assigned_target,
                                )
                            )
                            if assigned_target and expr_root is subnode:
                                var_sources[assigned_target] = (full_key, f"{rel}:{subnode.lineno}")
                    elif (
                        isinstance(subnode, ast.Attribute)
                        and id(subnode) not in call_funcs
                        and id(subnode) not in store_nodes
                    ):
                        attr_res = _extract_attr_chain(subnode)
                        if attr_res:
                            root_name, attrs = attr_res
                            if attrs and attrs[-1] in IGNORED_ATTR_NAMES:
                                continue
                            if _is_config_like_root(root_name, scope_cfg_vars):
                                if root_name in aliases:
                                    attrs = aliases[root_name].split(".") + attrs
                                full_key = ".".join(attrs)
                                analysis.read_sites.append(
                                    ReadSite(
                                        key=full_key,
                                        raw_expr=ast.unparse(subnode) if hasattr(ast, "unparse") else full_key,
                                        kind="attr",
                                        default=None,
                                        has_default=False,
                                        file=rel,
                                        line=subnode.lineno,
                                        assigned_var=assigned_target,
                                    )
                                )
                                if assigned_target and expr_root is subnode:
                                    var_sources[assigned_target] = (full_key, f"{rel}:{subnode.lineno}")

            # Detect hardcoded overwrite of a variable previously assigned from config!
            if assigned_target and assigned_target in var_sources and isinstance(stmt, (ast.Assign, ast.AnnAssign)):
                if stmt.value is not None:
                    ok_c, cval = _const_value(stmt.value)
                    # If it's a pure constant overwrite (not reading from config in this very line)
                    if ok_c and not isinstance(stmt.value, ast.Call):
                        key_name, read_loc = var_sources[assigned_target]
                        if read_loc != f"{rel}:{stmt.lineno}":
                            analysis.shadow_events.append(
                                ShadowEvent(
                                    key=key_name,
                                    var_name=assigned_target,
                                    read_site=read_loc,
                                    overwrite_site=f"{rel}:{stmt.lineno}",
                                    hardcoded_value=repr(cval),
                                    file=rel,
                                    line=stmt.lineno,
                                )
                            )

            # Recurse into child blocks (skip conditional `if x is None:` fallback assignments for shadow checks)
            if isinstance(stmt, ast.If):
                test_txt = ast.unparse(stmt.test) if hasattr(ast, "unparse") else ""
                is_none_guard = "is None" in test_txt
                if not is_none_guard:
                    scan_block(stmt.body, dict(var_sources), set(scope_cfg_vars))
                scan_block(stmt.orelse, dict(var_sources), set(scope_cfg_vars))
            elif isinstance(stmt, (ast.For, ast.While, ast.With)):
                scan_block(stmt.body, dict(var_sources), set(scope_cfg_vars))
            elif isinstance(stmt, ast.Try):
                scan_block(stmt.body, dict(var_sources), set(scope_cfg_vars))
                for h in stmt.handlers:
                    scan_block(h.body, dict(var_sources), set(scope_cfg_vars))
            elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                fn_cfg_vars = set(scope_cfg_vars)
                for arg in stmt.args.args + stmt.args.kwonlyargs:
                    if _is_config_like_root(arg.arg, set()):
                        fn_cfg_vars.add(arg.arg)
                scan_block(stmt.body, {}, fn_cfg_vars)
            elif isinstance(stmt, ast.ClassDef):
                scan_block(stmt.body, {}, set(scope_cfg_vars))

    scan_block(tree.body, {}, set(config_vars))


def _lineage_cli_flag(cfs: list[CliFlag]) -> str:
    if not cfs:
        return "-"
    if len(cfs) == 1 and not cfs[0].context:
        return cfs[0].display
    return "; ".join(f"{cf.display} [{cf.context}]" if cf.context else cf.display for cf in cfs)


def _lineage_cli_default(cfs: list[CliFlag], is_secret: bool) -> str:
    with_default = [cf for cf in cfs if cf.has_default]
    if not with_default:
        return "-"
    if len(cfs) == 1 and not cfs[0].context:
        return format_value(cfs[0].default, is_secret)
    return "; ".join(
        f"{format_value(cf.default, is_secret)} [{cf.context}]" if cf.context else format_value(cf.default, is_secret)
        for cf in with_default
    )


def analyze_static_wiring(
    parsed_cfg: ParsedConfig,
    entry_path: str | Path,
    project_root: str | Path | None = None,
) -> tuple[StaticAnalysis, list[ParameterLineage], list[Finding], int]:
    """Run AST wiring analysis and reconcile against declared config keys."""
    entry = Path(entry_path).resolve()
    root = Path(project_root).resolve() if project_root else entry.parent.resolve()

    analysis = StaticAnalysis()
    py_files = collect_local_python_files(entry, root)
    for pf in py_files:
        _analyze_file(pf, analysis, root)

    # Index declared config keys by full path and leaf name
    declared = parsed_cfg.entries
    leaf_to_full: dict[str, list[str]] = {}
    for full, centry in declared.items():
        leaf_to_full.setdefault(centry.leaf, []).append(full)

    # Also ignore intermediate section container reads (e.g. cfg["training"] when training.lr exists)
    section_prefixes = {e.section for e in declared.values() if e.section}
    for full in list(declared.keys()):
        parts = full.split(".")
        for i in range(1, len(parts)):
            section_prefixes.add(".".join(parts[:i]))

    # Resolve read sites to canonical declared keys or ghost keys
    loader_meta_flags = {
        cf.name
        for cf in analysis.cli_flags
        if cf.name in {"config", "config_file", "config_path", "cfg"}
    }
    key_reads: dict[str, list[ReadSite]] = {}
    ghost_reads: dict[str, list[ReadSite]] = {}
    for rs in analysis.read_sites:
        if rs.key in declared:
            key_reads.setdefault(rs.key, []).append(rs)
        elif rs.key in section_prefixes:
            # Section access (like cfg["training"]) — not a leaf parameter read nor a ghost
            continue
        elif rs.kind == "attr" and rs.key in loader_meta_flags:
            # CLI config-file path loader flag (e.g. args.config) — not a ghost parameter
            continue
        else:
            leaf = rs.key.split(".")[-1]
            cands = leaf_to_full.get(leaf, [])
            if len(cands) == 1:
                key_reads.setdefault(cands[0], []).append(rs)
            elif len(cands) > 1:
                # Match suffix if possible
                matched = [c for c in cands if c.endswith("." + rs.key) or c == rs.key]
                if matched:
                    key_reads.setdefault(matched[0], []).append(rs)
                else:
                    key_reads.setdefault(cands[0], []).append(rs)
            else:
                ghost_reads.setdefault(rs.key, []).append(rs)

    # Map CLI flags by canonical key or leaf
    # (one key can have flags on several subcommands, each with its own default)
    key_cli: dict[str, list[CliFlag]] = {}
    for cf in analysis.cli_flags:
        if cf.name in declared:
            key_cli.setdefault(cf.name, []).append(cf)
        else:
            cands = leaf_to_full.get(cf.name, [])
            if len(cands) == 1:
                key_cli.setdefault(cands[0], []).append(cf)
            else:
                key_cli.setdefault(cf.name, []).append(cf)

    # Map schema dataclass/BaseModel fields
    key_schema: dict[str, SchemaField] = {}
    for sf in analysis.schema_fields:
        if sf.name in declared:
            key_schema[sf.name] = sf
        else:
            cands = leaf_to_full.get(sf.name, [])
            if len(cands) == 1:
                key_schema[cands[0]] = sf

    # Map shadow events to canonical keys
    key_shadows: dict[str, list[ShadowEvent]] = {}
    for se in analysis.shadow_events:
        if se.key in declared:
            key_shadows.setdefault(se.key, []).append(se)
        else:
            leaf = se.key.split(".")[-1]
            cands = leaf_to_full.get(leaf, [])
            if cands:
                key_shadows.setdefault(cands[0], []).append(se)
            else:
                key_shadows.setdefault(se.key, []).append(se)

    findings: list[Finding] = []
    lineage_map: dict[str, ParameterLineage] = {}

    dead_keys: list[str] = []
    for full, centry in declared.items():
        reads = key_reads.get(full, [])
        cfs = key_cli.get(full, [])
        sf = key_schema.get(full)
        shadows = key_shadows.get(full, [])
        read_locs = [f"{r.file}:{r.line}" for r in reads]
        shadow_locs = [se.overwrite_site for se in shadows]

        lin = ParameterLineage(
            key=full,
            config_value=centry.display_value,
            config_line=centry.line,
            is_secret=centry.is_secret,
            cli_flag=_lineage_cli_flag(cfs),
            cli_default=_lineage_cli_default(cfs, centry.is_secret),
            ast_read_sites=read_locs,
            shadow_sites=shadow_locs,
        )
        lineage_map[full] = lin

        if not reads:
            dead_keys.append(full)

        # Check SHADOWED_KEY
        if shadows:
            for se in shadows:
                lin.finding_kinds.append("SHADOWED_KEY")
                lin.status = STATUS_FAIL
                findings.append(
                    Finding(
                        rule_id="CFG-SHADOW-001",
                        kind="SHADOWED_KEY",
                        severity=FINDING_SEVERITY["SHADOWED_KEY"],
                        status=STATUS_FAIL,
                        key=full,
                        title=f"Config key '{full}' shadowed by hardcoded constant {se.hardcoded_value}",
                        message=(
                            f"Parameter '{full}' is read at {se.read_site} and then overwritten by "
                            f"hardcoded constant {se.hardcoded_value} at {se.overwrite_site}."
                        ),
                        file=se.file,
                        line=se.line,
                        evidence=[f"Config line {centry.line}", f"Read: {se.read_site}", f"Overwrite: {se.overwrite_site}"],
                        suggestion=f"Remove the hardcoded assignment to '{se.var_name}' at {se.overwrite_site} and use the parsed config value.",
                        quip=DETECTIVE_QUIPS["SHADOWED_KEY"],
                    )
                )

        # Check DEFAULT_CLASH (YAML value vs argparse / schema / .get default)
        if not centry.is_secret:
            cli_clashes = [cf for cf in cfs if cf.has_default and cf.default != centry.value]
            if cli_clashes:
                if "DEFAULT_CLASH" not in lin.finding_kinds:
                    lin.finding_kinds.append("DEFAULT_CLASH")
                for cf in cli_clashes:
                    if lin.status == STATUS_PASS:
                        lin.status = STATUS_WARNING
                    where = f" for {cf.context}" if cf.context else ""
                    if cf.default_source == "set_defaults":
                        source_txt = f"set_defaults({cf.name}={cf.default!r}){where} in {cf.file}:{cf.line} overrides the default"
                        suggestion = (
                            "Drop the set_defaults() value or align it with the configuration file so the "
                            "subcommand does not silently override config values."
                        )
                    else:
                        source_txt = f"argparse flag {cf.display}{where} in {cf.file}:{cf.line} sets default={cf.default!r}"
                        suggestion = "Use default=None in argparse so config values are not silently overridden unless a CLI flag is explicitly passed."
                    title_ctx = f" ({cf.context})" if cf.context else ""
                    findings.append(
                        Finding(
                            rule_id="CFG-CLASH-001",
                            kind="DEFAULT_CLASH",
                            severity=FINDING_SEVERITY["DEFAULT_CLASH"],
                            status=STATUS_WARNING,
                            key=full,
                            title=f"Default clash on '{full}'{title_ctx}: config={centry.display_value} vs CLI={cf.default!r}",
                            message=f"Config file sets '{full}' to {centry.display_value}, but {source_txt}.",
                            file=cf.file,
                            line=cf.line,
                            evidence=[f"{parsed_cfg.path}:{centry.line}", f"{cf.file}:{cf.line}"],
                            suggestion=suggestion,
                            quip=DETECTIVE_QUIPS["DEFAULT_CLASH"],
                        )
                    )
            elif sf and sf.has_default and sf.default != centry.value:
                lin.finding_kinds.append("DEFAULT_CLASH")
                if lin.status == STATUS_PASS:
                    lin.status = STATUS_WARNING
                findings.append(
                    Finding(
                        rule_id="CFG-CLASH-002",
                        kind="DEFAULT_CLASH",
                        severity=FINDING_SEVERITY["DEFAULT_CLASH"],
                        status=STATUS_WARNING,
                        key=full,
                        title=f"Default clash on '{full}': config={centry.display_value} vs {sf.class_name}={sf.default!r}",
                        message=(
                            f"Config file sets '{full}' to {centry.display_value}, while {sf.class_name}.{sf.name} "
                            f"at {sf.file}:{sf.line} defaults to {sf.default!r}."
                        ),
                        file=sf.file,
                        line=sf.line,
                        evidence=[f"{parsed_cfg.path}:{centry.line}", f"{sf.file}:{sf.line}"],
                        suggestion="Align schema defaults with the configuration file or document precedence explicitly.",
                        quip=DETECTIVE_QUIPS["DEFAULT_CLASH"],
                    )
                )
            else:
                for rs in reads:
                    if rs.has_default and rs.default != centry.value:
                        lin.finding_kinds.append("DEFAULT_CLASH")
                        if lin.status == STATUS_PASS:
                            lin.status = STATUS_WARNING
                        findings.append(
                            Finding(
                                rule_id="CFG-CLASH-003",
                                kind="DEFAULT_CLASH",
                                severity=FINDING_SEVERITY["DEFAULT_CLASH"],
                                status=STATUS_WARNING,
                                key=full,
                                title=f"Fallback mismatch on '{full}': config={centry.display_value} vs .get default={rs.default!r}",
                                message=(
                                    f"Code at {rs.file}:{rs.line} supplies fallback default {rs.default!r} "
                                    f"that differs from config value {centry.display_value}."
                                ),
                                file=rs.file,
                                line=rs.line,
                                evidence=[f"{parsed_cfg.path}:{centry.line}", f"{rs.file}:{rs.line}"],
                                suggestion="Make the fallback match the canonical schema default.",
                                quip=DETECTIVE_QUIPS["DEFAULT_CLASH"],
                            )
                        )
                        break

    # Reconcile DEAD_KEY vs GHOST_KEY with TYPO_SUSPECT (Levenshtein <= 2)
    matched_ghosts: set[str] = set()
    matched_dead: set[str] = set()

    for dk in dead_keys:
        d_leaf = declared[dk].leaf
        best_ghost: str | None = None
        best_dist = 99
        for gk in ghost_reads:
            g_leaf = gk.split(".")[-1]
            if len(d_leaf) < 3 or len(g_leaf) < 3:
                continue
            dist = min(levenshtein(dk.lower(), gk.lower()), levenshtein(d_leaf.lower(), g_leaf.lower()))
            if dist <= 2 and dist < best_dist:
                best_dist = dist
                best_ghost = gk
        if best_ghost is not None:
            matched_dead.add(dk)
            matched_ghosts.add(best_ghost)
            rs0 = ghost_reads[best_ghost][0]
            lin = lineage_map[dk]
            lin.finding_kinds.append("TYPO_SUSPECT")
            lin.status = STATUS_FAIL
            lin.notes = f"Code reads '{best_ghost}' at {rs0.file}:{rs0.line} (edit distance {best_dist})"
            findings.append(
                Finding(
                    rule_id="CFG-TYPO-001",
                    kind="TYPO_SUSPECT",
                    severity=FINDING_SEVERITY["TYPO_SUSPECT"],
                    status=STATUS_FAIL,
                    key=dk,
                    title=f"Typo suspect: config declares '{dk}' but code reads '{best_ghost}'",
                    message=(
                        f"Declared key '{dk}' (line {declared[dk].line}) has zero exact reads, while code reads "
                        f"undeclared key '{best_ghost}' at {rs0.file}:{rs0.line} (Levenshtein distance {best_dist})."
                    ),
                    file=rs0.file,
                    line=rs0.line,
                    evidence=[f"Declared: {dk} (line {declared[dk].line})", f"Read: {best_ghost} ({rs0.file}:{rs0.line})"],
                    suggestion=f"Rename '{best_ghost}' to '{dk}' at {rs0.file}:{rs0.line} (or fix the config key spelling).",
                    quip=DETECTIVE_QUIPS["TYPO_SUSPECT"],
                )
            )

    for dk in dead_keys:
        if dk in matched_dead:
            continue
        centry = declared[dk]
        lin = lineage_map[dk]
        lin.finding_kinds.append("DEAD_KEY")
        lin.status = STATUS_FAIL
        lin.notes = "Declared in config; zero AST read sites found"
        findings.append(
            Finding(
                rule_id="CFG-DEAD-001",
                kind="DEAD_KEY",
                severity=FINDING_SEVERITY["DEAD_KEY"],
                status=STATUS_FAIL,
                key=dk,
                title=f"Dead config key '{dk}' is never read in code",
                message=f"Key '{dk}' ({centry.display_value}) declared at line {centry.line} has no AST read sites across {len(py_files)} inspected Python file(s).",
                file=parsed_cfg.path,
                line=centry.line,
                evidence=[f"{parsed_cfg.path}:{centry.line}"],
                suggestion=f"Wire '{dk}' into your training/runtime code or remove the dead key from the config file.",
                quip=DETECTIVE_QUIPS["DEAD_KEY"],
            )
        )

    for gk, reads in ghost_reads.items():
        if gk in matched_ghosts:
            continue
        rs0 = reads[0]
        locs = [f"{r.file}:{r.line}" for r in reads]
        lin = ParameterLineage(
            key=gk,
            config_value="<UNDECLARED>",
            config_line=None,
            ast_read_sites=locs,
            status=STATUS_WARNING,
            finding_kinds=["GHOST_KEY"],
            notes="Read in code but missing from config file",
        )
        lineage_map[gk] = lin
        findings.append(
            Finding(
                rule_id="CFG-GHOST-001",
                kind="GHOST_KEY",
                severity=FINDING_SEVERITY["GHOST_KEY"],
                status=STATUS_WARNING,
                key=gk,
                title=f"Ghost key '{gk}' read in code but missing from config",
                message=f"Code reads '{gk}' at {', '.join(locs)}, which is not declared in {parsed_cfg.path}.",
                file=rs0.file,
                line=rs0.line,
                evidence=locs,
                suggestion=f"Declare '{gk}' in {parsed_cfg.path} and validate it in your schema.",
                quip=DETECTIVE_QUIPS["GHOST_KEY"],
            )
        )

    score = compute_score(findings)
    return analysis, list(lineage_map.values()), findings, score


def compute_score(findings: list[Finding]) -> int:
    """Compute Wiring Fidelity Score (0-100) from active findings."""
    penalty = sum(FINDING_PENALTIES.get(f.kind, 10) for f in findings)
    return max(0, min(100, 100 - penalty))
