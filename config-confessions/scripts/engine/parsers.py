"""Config Confessions — Zero-dependency safe config parsers with secret redaction."""

from __future__ import annotations

import configparser
import fnmatch
import json
import re
from pathlib import Path
from typing import Any

from .models import ConfigEntry, ParsedConfig

SECRET_PATTERNS = ("*key*", "*token*", "*secret*", "*password*")
REDACTED = "***REDACTED***"

try:
    import yaml as _pyyaml  # type: ignore
except ImportError:
    _pyyaml = None

try:
    import tomllib as _tomllib  # type: ignore
except ImportError:
    try:
        import tomli as _tomllib  # type: ignore
    except ImportError:
        _tomllib = None


def is_secret_key(key: str) -> bool:
    """Return True when any segment or full key matches secret patterns."""
    low = key.lower()
    for pat in SECRET_PATTERNS:
        if fnmatch.fnmatchcase(low, pat):
            return True
    for seg in re.split(r"[.\-/]+", low):
        for pat in SECRET_PATTERNS:
            if fnmatch.fnmatchcase(seg, pat):
                return True
    return False


def format_value(value: Any, secret: bool = False) -> str:
    if secret:
        return REDACTED
    if isinstance(value, str):
        return repr(value) if len(value) <= 48 else repr(value[:45] + "...")
    text = repr(value)
    return text if len(text) <= 52 else text[:49] + "..."


def _strip_yaml_comment(line: str) -> str:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def _split_top_level(text: str, sep: str = ",") -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_s = False
    in_d = False
    for ch in text:
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif not in_s and not in_d:
            if ch in "[{(":
                depth += 1
            elif ch in "]})":
                depth = max(0, depth - 1)
            elif ch == sep and depth == 0:
                parts.append("".join(buf).strip())
                buf = []
                continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return ""
    if (s.startswith('"') and s.endswith('"')) or (s.startswith("'") and s.endswith("'")):
        if len(s) >= 2:
            inner = s[1:-1]
            if s.startswith('"'):
                inner = inner.replace('\\"', '"').replace("\\n", "\n")
            return inner
    low = s.lower()
    if low in ("null", "~", "none"):
        return None
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_top_level(inner)]
    if s.startswith("{") and s.endswith("}"):
        inner = s[1:-1].strip()
        out: dict[str, Any] = {}
        if not inner:
            return out
        for item in _split_top_level(inner):
            if ":" in item:
                k, v = item.split(":", 1)
                out[_parse_scalar(k) if k.strip().startswith(("'", '"')) else k.strip()] = _parse_scalar(v)
        return out
    if re.fullmatch(r"[+-]?\d+", s):
        try:
            return int(s)
        except ValueError:
            pass
    if re.fullmatch(r"[+-]?(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?", s):
        try:
            return float(s)
        except ValueError:
            pass
    return s


def _split_yaml_kv(text: str) -> tuple[str, str] | None:
    in_s = False
    in_d = False
    for idx, ch in enumerate(text):
        if ch == "'" and not in_d:
            in_s = not in_s
        elif ch == '"' and not in_s:
            in_d = not in_d
        elif ch == ":" and not in_s and not in_d:
            if idx + 1 == len(text) or text[idx + 1].isspace():
                return text[:idx].strip().strip("'\""), text[idx + 1 :].strip()
    return None


def parse_yaml_subset(text: str) -> dict[str, Any]:
    """Parse a clean nested YAML subset using stdlib only."""
    lines: list[tuple[int, int, str]] = []
    for lineno, raw in enumerate(text.splitlines(), start=1):
        cleaned = _strip_yaml_comment(raw).rstrip()
        if not cleaned.strip() or cleaned.strip() in ("---", "..."):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        lines.append((lineno, indent, cleaned.strip()))

    def parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(lines):
            return {}, idx
        _, first_indent, first_content = lines[idx]
        if first_content.startswith("- "):
            arr: list[Any] = []
            while idx < len(lines):
                _, ind, content = lines[idx]
                if ind < min_indent or not content.startswith("- "):
                    break
                if ind != first_indent:
                    break
                rest = content[2:].strip()
                kv = _split_yaml_kv(rest)
                if kv is not None:
                    k, v = kv
                    item_dict: dict[str, Any] = {}
                    if v == "":
                        sub, next_idx = parse_block(idx + 1, ind + 2)
                        item_dict[k] = sub
                        idx = next_idx
                    else:
                        item_dict[k] = _parse_scalar(v)
                        idx += 1
                    while idx < len(lines) and lines[idx][1] > ind and not lines[idx][2].startswith("- "):
                        _, sub_ind, sub_content = lines[idx]
                        sub_kv = _split_yaml_kv(sub_content)
                        if sub_kv is None:
                            idx += 1
                            continue
                        sk, sv = sub_kv
                        if sv == "":
                            sub_val, idx = parse_block(idx + 1, sub_ind + 1)
                            item_dict[sk] = sub_val
                        else:
                            item_dict[sk] = _parse_scalar(sv)
                            idx += 1
                    arr.append(item_dict)
                else:
                    arr.append(_parse_scalar(rest))
                    idx += 1
            return arr, idx

        mapping: dict[str, Any] = {}
        while idx < len(lines):
            _, ind, content = lines[idx]
            if ind < min_indent:
                break
            if content.startswith("- "):
                break
            kv = _split_yaml_kv(content)
            if kv is None:
                idx += 1
                continue
            key, val = kv
            if val == "":
                if idx + 1 < len(lines) and lines[idx + 1][1] > ind:
                    sub, idx = parse_block(idx + 1, lines[idx + 1][1])
                    mapping[key] = sub
                elif idx + 1 < len(lines) and lines[idx + 1][1] == ind and lines[idx + 1][2].startswith("- "):
                    sub, idx = parse_block(idx + 1, ind)
                    mapping[key] = sub
                else:
                    mapping[key] = {}
                    idx += 1
            else:
                mapping[key] = _parse_scalar(val)
                idx += 1
        return mapping, idx

    parsed, _ = parse_block(0, 0)
    return parsed if isinstance(parsed, dict) else {}


def _parse_toml_subset(text: str) -> dict[str, Any]:
    """Minimal TOML subset fallback for Python 3.10 when tomli is absent."""
    root: dict[str, Any] = {}
    current = root
    for raw in text.splitlines():
        line = _strip_yaml_comment(raw).strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            sect = line[1:-1].strip().strip("[]")
            target = root
            for part in sect.split("."):
                part = part.strip().strip("'\"")
                target = target.setdefault(part, {})
            current = target
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            key = k.strip().strip("'\"")
            current[key] = _parse_scalar(v.strip())
    return root


def _index_key_lines(text: str, fmt: str) -> dict[str, int]:
    """Best-effort line numbers for flattened keys and leaf names."""
    line_map: dict[str, int] = {}
    lines = text.splitlines()
    if fmt == "json":
        for lineno, line in enumerate(lines, start=1):
            m = re.match(r'^\s*"([^"]+)"\s*:', line)
            if m and m.group(1) not in line_map:
                line_map[m.group(1)] = lineno
        return line_map

    if fmt in ("toml", "ini"):
        section = ""
        for lineno, raw in enumerate(lines, start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith(("#", ";")):
                continue
            if stripped.startswith("[") and stripped.endswith("]"):
                section = stripped.strip("[]").strip()
                continue
            if "=" in stripped:
                k = stripped.split("=", 1)[0].strip().strip("'\"")
                full = f"{section}.{k}" if section else k
                line_map.setdefault(full, lineno)
                line_map.setdefault(k, lineno)
        return line_map

    # YAML indentation-aware tracker
    stack: list[tuple[int, str]] = []
    for lineno, raw in enumerate(lines, start=1):
        cleaned = _strip_yaml_comment(raw).rstrip()
        if not cleaned.strip() or cleaned.strip().startswith("- "):
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        kv = _split_yaml_kv(cleaned.strip())
        if kv is None:
            continue
        key, _ = kv
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, key))
        full = ".".join(k for _, k in stack)
        line_map.setdefault(full, lineno)
        line_map.setdefault(key, lineno)
    return line_map


def _flatten_mapping(
    data: dict[str, Any],
    line_map: dict[str, int],
    prefix: str = "",
) -> dict[str, ConfigEntry]:
    entries: dict[str, ConfigEntry] = {}
    for raw_k, val in data.items():
        k = str(raw_k)
        full = f"{prefix}.{k}" if prefix else k
        if isinstance(val, dict) and val:
            entries.update(_flatten_mapping(val, line_map, full))
        else:
            secret = is_secret_key(full)
            lineno = line_map.get(full) or line_map.get(k) or 1
            entries[full] = ConfigEntry(
                key=full,
                leaf=k,
                value=val,
                display_value=format_value(val, secret=secret),
                line=lineno,
                is_secret=secret,
                section=prefix,
            )
    return entries


def parse_config_file(path: str | Path) -> ParsedConfig:
    """Safely parse YAML, JSON, TOML, or INI config files into flattened ConfigEntry records."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"Config file not found: {p}")
    text = p.read_text(encoding="utf-8")
    ext = p.suffix.lower()
    warnings: list[str] = []

    if ext in (".yaml", ".yml"):
        fmt = "yaml"
        if _pyyaml is not None:
            try:
                loaded = _pyyaml.safe_load(text)
                raw = loaded if isinstance(loaded, dict) else {}
            except Exception as exc:
                warnings.append(f"PyYAML failed ({exc}); fell back to built-in YAML subset parser.")
                raw = parse_yaml_subset(text)
        else:
            raw = parse_yaml_subset(text)
    elif ext == ".json":
        fmt = "json"
        loaded = json.loads(text)
        raw = loaded if isinstance(loaded, dict) else {}
    elif ext == ".toml":
        fmt = "toml"
        if _tomllib is not None:
            raw = _tomllib.loads(text)
        else:
            raw = _parse_toml_subset(text)
    elif ext in (".ini", ".cfg"):
        fmt = "ini"
        cp = configparser.ConfigParser()
        cp.read_string(text)
        raw = {s: {k: _parse_scalar(v) for k, v in cp.items(s)} for s in cp.sections()}
        if cp.defaults():
            raw["DEFAULT"] = {k: _parse_scalar(v) for k, v in cp.defaults().items()}
    else:
        # Try JSON then YAML subset
        fmt = "yaml"
        try:
            loaded = json.loads(text)
            if isinstance(loaded, dict):
                fmt = "json"
                raw = loaded
            else:
                raw = {}
        except json.JSONDecodeError:
            raw = parse_yaml_subset(text)

    line_map = _index_key_lines(text, fmt)
    entries = _flatten_mapping(raw, line_map)
    return ParsedConfig(path=str(p), fmt=fmt, entries=entries, raw_nested=raw, warnings=warnings)


def write_perturbed_config(
    src_path: str | Path,
    dst_path: str | Path,
    target_key: str,
    new_value: Any,
) -> None:
    """Write a modified copy of a config file with one key safely perturbed."""
    src = Path(src_path)
    dst = Path(dst_path)
    parsed = parse_config_file(src)
    data = json.loads(json.dumps(parsed.raw_nested))  # deep copy JSON-compatible tree

    parts = target_key.split(".")
    cursor = data
    for part in parts[:-1]:
        if isinstance(cursor, dict) and isinstance(cursor.get(part), dict):
            cursor = cursor[part]
        else:
            cursor = None
            break
    if isinstance(cursor, dict) and parts[-1] in cursor:
        cursor[parts[-1]] = new_value
    elif isinstance(data, dict):
        data[target_key] = new_value

    ext = src.suffix.lower()
    if ext == ".json":
        dst.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return
    if ext in (".yaml", ".yml"):
        dst.write_text(_dump_yaml_dict(data), encoding="utf-8")
        return
    if ext == ".toml":
        dst.write_text(_dump_toml_dict(data), encoding="utf-8")
        return
    if ext in (".ini", ".cfg"):
        cp = configparser.ConfigParser()
        for sect, val in data.items():
            if isinstance(val, dict):
                cp[sect] = {k: str(v) for k, v in val.items()}
        with dst.open("w", encoding="utf-8") as fh:
            cp.write(fh)
        return
    dst.write_text(_dump_yaml_dict(data), encoding="utf-8")


def _dump_yaml_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return repr(val)
    if isinstance(val, list):
        return "[" + ", ".join(_dump_yaml_scalar(v) for v in val) + "]"
    s = str(val)
    if re.search(r"[:#\n\[\]{}]", s) or s == "":
        return json.dumps(s)
    return s


def _dump_yaml_dict(data: dict[str, Any], indent: int = 0) -> str:
    lines: list[str] = []
    pad = " " * indent
    for k, v in data.items():
        if isinstance(v, dict):
            lines.append(f"{pad}{k}:")
            lines.append(_dump_yaml_dict(v, indent + 2).rstrip("\n"))
        else:
            lines.append(f"{pad}{k}: {_dump_yaml_scalar(v)}")
    return "\n".join(lines) + "\n"


def _dump_toml_dict(data: dict[str, Any]) -> str:
    top_lines: list[str] = []
    sect_lines: list[str] = []
    for k, v in data.items():
        if isinstance(v, dict):
            sect_lines.append(f"\n[{k}]")
            for sk, sv in v.items():
                sect_lines.append(f"{sk} = {_dump_toml_val(sv)}")
        else:
            top_lines.append(f"{k} = {_dump_toml_val(v)}")
    return "\n".join(top_lines + sect_lines).lstrip("\n") + "\n"


def _dump_toml_val(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return repr(val)
    if isinstance(val, list):
        return "[" + ", ".join(_dump_toml_val(v) for v in val) + "]"
    return json.dumps(str(val))
