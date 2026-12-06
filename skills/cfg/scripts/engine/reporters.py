"""Config Confessions — Terminal, JSON, Markdown, SARIF, and offline HTML reporters."""

from __future__ import annotations

import html
import json
from typing import Any

from .models import (
    PROJECT_NAME,
    STATUS_FAIL,
    STATUS_NOT_RUN,
    STATUS_PASS,
    STATUS_UNKNOWN,
    STATUS_WARNING,
    VERSION,
    AuditReport,
)


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_sarif(report: AuditReport) -> str:
    rules_seen: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    sev_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }

    for f in report.findings:
        if f.rule_id not in rules_seen:
            rules_seen[f.rule_id] = {
                "id": f.rule_id,
                "name": f.kind,
                "shortDescription": {"text": f.kind.replace("_", " ").title()},
                "fullDescription": {"text": f.quip or f.message},
                "defaultConfiguration": {"level": sev_map.get(f.severity, "warning")},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": sev_map.get(f.severity, "warning"),
                "message": {"text": f"{f.title}. {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file.replace("\\", "/")},
                            "region": {"startLine": max(1, int(f.line or 1))},
                        }
                    }
                ],
                "properties": {
                    "kind": f.kind,
                    "key": f.key,
                    "status": f.status,
                    "suggestion": f.suggestion,
                },
            }
        )

    sarif = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": PROJECT_NAME,
                        "version": VERSION,
                        "informationUri": "https://github.com/himanshu5trpth/config-confessions",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def render_terminal(report: AuditReport, *, verbose: bool = False, quiet: bool = False) -> str:
    counts = report.status_counts()
    if quiet:
        return (
            f"{PROJECT_NAME} | Score: {report.score}/100 ({report.verdict}) | "
            f"PASS={counts[STATUS_PASS]} FAIL={counts[STATUS_FAIL]} "
            f"WARNING={counts[STATUS_WARNING]} UNKNOWN={counts[STATUS_UNKNOWN]} NOT_RUN={counts[STATUS_NOT_RUN]}\n"
        )

    lines: list[str] = []
    lines.append(f"=== {PROJECT_NAME} (cfg v{VERSION}) ===")
    lines.append(f"Config : {report.config_file}")
    lines.append(f"Entry  : {report.entry_file} ({len(report.files_inspected)} module(s) inspected)")
    lines.append(f"Wiring Fidelity Score: {report.score}/100  |  Verdict: {report.verdict}")
    lines.append(f"Detective Note: {report.verdict_quip}")
    lines.append(
        "Counts : "
        + "  ".join(
            f"{k}={counts[k]}"
            for k in (STATUS_PASS, STATUS_FAIL, STATUS_WARNING, STATUS_UNKNOWN, STATUS_NOT_RUN)
        )
    )
    lines.append("")

    if report.findings:
        lines.append(f"Interrogation Findings ({len(report.findings)}):")
        for idx, f in enumerate(report.findings, start=1):
            lines.append(f"  [{f.status}] {f.kind} ({f.rule_id}) — {f.title}")
            lines.append(f"     Where : {f.file}:{f.line}")
            if verbose:
                lines.append(f"     Detail: {f.message}")
                if f.quip:
                    lines.append(f"     Quip  : {f.quip}")
            if f.suggestion:
                lines.append(f"     Fix   : {f.suggestion}")
        lines.append("")
    else:
        lines.append("Interrogation Findings (0): All declared keys clocked in honestly.")
        lines.append("")

    lines.append("Parameter Lineage Summary:")
    header = f"  {'Key':<26} {'Val':<16} {'CLI Flag':<16} {'AST Reads':<22} {'Smoke':<18} {'Perturb':<18} {'Status'}"
    lines.append(header)
    lines.append("  " + "-" * (len(header) - 2))
    for item in report.lineage:
        reads = ", ".join(item.ast_read_sites[:2]) if item.ast_read_sites else "-"
        if len(item.ast_read_sites) > 2:
            reads += f" (+{len(item.ast_read_sites) - 2})"
        lines.append(
            f"  {item.key[:25]:<26} {item.config_value[:15]:<16} {item.cli_flag[:15]:<16} "
            f"{reads[:21]:<22} {item.smoke_status[:17]:<18} {item.perturb_status[:17]:<18} {item.status}"
        )

    if verbose and report.repair_diff:
        lines.append("")
        lines.append("Proposed Non-Mutating Repair Diff:")
        lines.append(report.repair_diff.rstrip())

    return "\n".join(lines) + "\n"


def render_markdown(report: AuditReport) -> str:
    counts = report.status_counts()
    lines = [
        f"# {PROJECT_NAME} Report",
        "",
        f"- **Config file**: `{report.config_file}`",
        f"- **Entrypoint**: `{report.entry_file}`",
        f"- **Wiring Fidelity Score**: **{report.score}/100** ({report.verdict})",
        f"- **Summary**: PASS={counts[STATUS_PASS]}, FAIL={counts[STATUS_FAIL]}, WARNING={counts[STATUS_WARNING]}, UNKNOWN={counts[STATUS_UNKNOWN]}, NOT_RUN={counts[STATUS_NOT_RUN]}",
        "",
        f"> {report.verdict_quip}",
        "",
        "## Parameter Lineage Board",
        "",
        "| Config Key | Value | CLI Flag | AST Read Sites | Smoke Observation | Perturbation Result | Status |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for item in report.lineage:
        reads = "<br>".join(f"`{r}`" for r in item.ast_read_sites) if item.ast_read_sites else "-"
        smoke_cell = item.smoke_status
        if item.smoke_sites:
            smoke_cell += " (" + ", ".join(f"`{s}`" for s in item.smoke_sites[:2]) + ")"
        pert_cell = item.perturb_status
        if item.perturb_delta and item.perturb_delta != "-":
            pert_cell += f" — {item.perturb_delta}"
        lines.append(
            f"| `{item.key}` | `{item.config_value}` | `{item.cli_flag}` | {reads} | {smoke_cell} | {pert_cell} | **{item.status}** |"
        )

    lines.extend(["", "## Findings", ""])
    if not report.findings:
        lines.append("No placebo keys, typos, default clashes, or shadowing detected.")
    else:
        for f in report.findings:
            lines.append(f"### [{f.status}] `{f.kind}` — {f.title}")
            lines.append(f"- **Location**: `{f.file}:{f.line}`")
            lines.append(f"- **Details**: {f.message}")
            if f.suggestion:
                lines.append(f"- **Suggested Fix**: {f.suggestion}")
            if f.quip:
                lines.append(f"- **Detective Note**: _{f.quip}_")
            lines.append("")

    if report.repair_diff:
        lines.extend(["## Proposed Repair Diff", "", "```diff", report.repair_diff.rstrip(), "```", ""])

    return "\n".join(lines) + "\n"


def render_html(report: AuditReport) -> str:
    """Render a self-contained single-file offline dark-mode Parameter Lineage Board."""
    esc = html.escape
    counts = report.status_counts()
    score = report.score
    if score >= 90:
        score_color = "#22c55e"
    elif score >= 75:
        score_color = "#38bdf8"
    elif score >= 50:
        score_color = "#f59e0b"
    else:
        score_color = "#ef4444"

    lineage_rows: list[str] = []
    for item in report.lineage:
        reads_html = (
            "<br>".join(f"<code>{esc(r)}</code>" for r in item.ast_read_sites)
            if item.ast_read_sites
            else '<span class="muted">none</span>'
        )
        if item.shadow_sites:
            reads_html += "<br><span class='bad-note'>shadowed @ " + esc(", ".join(item.shadow_sites)) + "</span>"

        smoke_html = f'<span class="pill pill-{esc(item.smoke_status)}">{esc(item.smoke_status)}</span>'
        if item.smoke_sites:
            smoke_html += "<div class='sub'>" + "<br>".join(esc(s) for s in item.smoke_sites[:2]) + "</div>"

        perturb_html = f'<span class="pill pill-{esc(item.perturb_status)}">{esc(item.perturb_status)}</span>'
        if item.perturb_delta and item.perturb_delta != "-":
            perturb_html += f"<div class='sub'>{esc(item.perturb_delta)}</div>"

        cli_html = f"<code>{esc(item.cli_flag)}</code>"
        if item.cli_default != "-":
            cli_html += f"<div class='sub'>default: {esc(item.cli_default)}</div>"

        lineage_rows.append(
            f'<tr data-status="{esc(item.status)}" data-key="{esc(item.key.lower())}">'
            f'<td><strong>{esc(item.key)}</strong><div class="sub">line {item.config_line or "-"} &middot; <code>{esc(item.config_value)}</code></div></td>'
            f"<td>{cli_html}</td>"
            f"<td>{reads_html}</td>"
            f"<td>{smoke_html}</td>"
            f"<td>{perturb_html}</td>"
            f'<td><span class="badge badge-{esc(item.status)}">{esc(item.status)}</span>'
            + (f"<div class='sub'>{esc(', '.join(item.finding_kinds))}</div>" if item.finding_kinds else "")
            + "</td></tr>"
        )

    finding_cards: list[str] = []
    for f in report.findings:
        finding_cards.append(
            f'<div class="finding-card border-{esc(f.status)}">'
            f'<div class="finding-head"><span class="badge badge-{esc(f.status)}">{esc(f.kind)}</span>'
            f'<span class="finding-title">{esc(f.title)}</span>'
            f'<span class="finding-loc">{esc(f.file)}:{f.line}</span></div>'
            f'<p class="finding-msg">{esc(f.message)}</p>'
            + (f'<p class="finding-fix"><strong>Repair:</strong> {esc(f.suggestion)}</p>' if f.suggestion else "")
            + (f'<p class="finding-quip">&ldquo;{esc(f.quip)}&rdquo;</p>' if f.quip else "")
            + "</div>"
        )

    findings_block = (
        "\n".join(finding_cards)
        if finding_cards
        else '<div class="empty-ok">Zero confessions extracted. Every declared key is genuinely wired.</div>'
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{esc(PROJECT_NAME)} — Parameter Lineage Board</title>
<style>
  :root {{
    --bg: #090d16;
    --panel: #111827;
    --panel-2: #1a2333;
    --border: #263248;
    --text: #e5e7eb;
    --muted: #94a3b8;
    --pass: #22c55e;
    --fail: #ef4444;
    --warn: #f59e0b;
    --unknown: #a855f7;
    --notrun: #64748b;
    --accent: #38bdf8;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 28px;
    background: radial-gradient(circle at top right, #131f38 0%, var(--bg) 55%);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: 1.5;
  }}
  .container {{ max-width: 1220px; margin: 0 auto; }}
  .hero {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 20px;
    padding: 22px 26px;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 14px;
    margin-bottom: 20px;
  }}
  .hero h1 {{ margin: 0 0 4px 0; font-size: 24px; letter-spacing: -0.02em; }}
  .hero .subline {{ color: var(--muted); font-size: 14px; }}
  .quip {{
    margin-top: 10px;
    padding: 8px 12px;
    background: rgba(56, 189, 248, 0.08);
    border-left: 3px solid var(--accent);
    border-radius: 6px;
    color: #cbd5e1;
    font-style: italic;
    font-size: 13.5px;
  }}
  .score-box {{
    min-width: 190px;
    text-align: center;
    padding: 14px 18px;
    background: var(--panel-2);
    border: 1px solid var(--border);
    border-radius: 12px;
  }}
  .score-num {{ font-size: 38px; font-weight: 800; color: {score_color}; line-height: 1.1; }}
  .score-label {{ font-size: 12px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
  .verdict-pill {{
    display: inline-block;
    margin-top: 6px;
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 12px;
    font-weight: 700;
    background: rgba(255,255,255,0.06);
    color: {score_color};
  }}
  .cards {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 12px;
    margin-bottom: 20px;
  }}
  .stat-card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 16px;
  }}
  .stat-card .k {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.08em; color: var(--muted); }}
  .stat-card .v {{ font-size: 24px; font-weight: 700; margin-top: 2px; }}
  .toolbar {{
    display: flex;
    flex-wrap: wrap;
    justify-content: space-between;
    align-items: center;
    gap: 10px;
    margin-bottom: 12px;
  }}
  .filters {{ display: flex; flex-wrap: wrap; gap: 6px; }}
  .filter-btn {{
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 6px 12px;
    font-size: 12.5px;
    cursor: pointer;
  }}
  .filter-btn.active {{ background: var(--accent); color: #06121f; border-color: var(--accent); font-weight: 700; }}
  .search-input {{
    background: var(--panel);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 7px 12px;
    font-size: 13px;
    min-width: 240px;
  }}
  .board-wrap {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 12px;
    overflow-x: auto;
    margin-bottom: 24px;
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ padding: 12px 14px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ background: var(--panel-2); color: var(--muted); font-size: 11.5px; text-transform: uppercase; letter-spacing: 0.06em; }}
  tr:last-child td {{ border-bottom: none; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #93c5fd; }}
  .sub {{ font-size: 11.5px; color: var(--muted); margin-top: 3px; }}
  .muted {{ color: var(--muted); font-style: italic; }}
  .bad-note {{ color: #fca5a5; font-size: 11.5px; font-weight: 600; }}
  .badge, .pill {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.04em;
  }}
  .badge-PASS, .pill-OBSERVED_READ, .pill-BEHAVIOR_VERIFIED {{ background: rgba(34,197,94,0.16); color: #86efac; border: 1px solid rgba(34,197,94,0.35); }}
  .badge-FAIL, .pill-PLACEBO_NO_EFFECT {{ background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.35); }}
  .badge-WARNING {{ background: rgba(245,158,11,0.16); color: #fcd34d; border: 1px solid rgba(245,158,11,0.35); }}
  .badge-UNKNOWN, .pill-UNOBSERVED, .pill-UNKNOWN, .pill-TIMEOUT {{ background: rgba(168,85,247,0.16); color: #d8b4fe; border: 1px solid rgba(168,85,247,0.35); }}
  .badge-NOT_RUN, .pill-NOT_RUN {{ background: rgba(100,116,139,0.18); color: #cbd5e1; border: 1px solid rgba(100,116,139,0.35); }}
  h2 {{ font-size: 18px; margin: 22px 0 12px 0; }}
  .finding-card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-left-width: 4px;
    border-radius: 10px;
    padding: 14px 16px;
    margin-bottom: 12px;
  }}
  .border-FAIL {{ border-left-color: var(--fail); }}
  .border-WARNING {{ border-left-color: var(--warn); }}
  .border-PASS {{ border-left-color: var(--pass); }}
  .finding-head {{ display: flex; flex-wrap: wrap; align-items: center; gap: 10px; }}
  .finding-title {{ font-weight: 700; font-size: 14px; }}
  .finding-loc {{ margin-left: auto; font-family: monospace; font-size: 12px; color: var(--muted); }}
  .finding-msg {{ margin: 8px 0 4px 0; font-size: 13px; color: #cbd5e1; }}
  .finding-fix {{ margin: 4px 0; font-size: 12.5px; color: #86efac; }}
  .finding-quip {{ margin: 4px 0 0 0; font-size: 12px; color: var(--muted); font-style: italic; }}
  details {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 16px;
    margin-top: 14px;
  }}
  summary {{ cursor: pointer; font-weight: 600; color: var(--accent); }}
  pre {{
    margin: 12px 0 0 0;
    padding: 12px;
    background: #05080f;
    border-radius: 8px;
    overflow-x: auto;
    font-size: 12px;
    color: #cbd5e1;
  }}
  .empty-ok {{
    padding: 16px;
    background: rgba(34,197,94,0.1);
    border: 1px solid rgba(34,197,94,0.3);
    border-radius: 10px;
    color: #86efac;
  }}
</style>
</head>
<body>
<div class="container">
  <div class="hero">
    <div>
      <h1>{esc(PROJECT_NAME)} &mdash; Parameter Lineage Board</h1>
      <div class="subline">Config: <code>{esc(report.config_file)}</code> &middot; Entry: <code>{esc(report.entry_file)}</code> &middot; Modules: {len(report.files_inspected)}</div>
      <div class="quip">&ldquo;{esc(report.verdict_quip)}&rdquo;</div>
    </div>
    <div class="score-box">
      <div class="score-label">Wiring Fidelity</div>
      <div class="score-num">{score}<span style="font-size:18px;color:#94a3b8">/100</span></div>
      <div class="verdict-pill">{esc(report.verdict)}</div>
    </div>
  </div>

  <div class="cards">
    <div class="stat-card"><div class="k">PASS</div><div class="v" style="color:var(--pass)">{counts[STATUS_PASS]}</div></div>
    <div class="stat-card"><div class="k">FAIL</div><div class="v" style="color:var(--fail)">{counts[STATUS_FAIL]}</div></div>
    <div class="stat-card"><div class="k">WARNING</div><div class="v" style="color:var(--warn)">{counts[STATUS_WARNING]}</div></div>
    <div class="stat-card"><div class="k">UNKNOWN</div><div class="v" style="color:var(--unknown)">{counts[STATUS_UNKNOWN]}</div></div>
    <div class="stat-card"><div class="k">NOT_RUN</div><div class="v" style="color:var(--notrun)">{counts[STATUS_NOT_RUN]}</div></div>
  </div>

  <div class="toolbar">
    <div class="filters">
      <button class="filter-btn active" onclick="setFilter('ALL', this)">All ({len(report.lineage)})</button>
      <button class="filter-btn" onclick="setFilter('FAIL', this)">FAIL ({counts[STATUS_FAIL]})</button>
      <button class="filter-btn" onclick="setFilter('WARNING', this)">WARNING ({counts[STATUS_WARNING]})</button>
      <button class="filter-btn" onclick="setFilter('PASS', this)">PASS ({counts[STATUS_PASS]})</button>
      <button class="filter-btn" onclick="setFilter('UNKNOWN', this)">UNKNOWN ({counts[STATUS_UNKNOWN]})</button>
      <button class="filter-btn" onclick="setFilter('NOT_RUN', this)">NOT_RUN ({counts[STATUS_NOT_RUN]})</button>
    </div>
    <input class="search-input" type="search" placeholder="Filter by key name..." oninput="setSearch(this.value)" />
  </div>

  <div class="board-wrap">
    <table>
      <thead>
        <tr>
          <th>Config Key</th>
          <th>CLI Flag</th>
          <th>AST Read Site</th>
          <th>Smoke Observation</th>
          <th>Perturbation Result</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody id="lineage-body">
        {"".join(lineage_rows)}
      </tbody>
    </table>
  </div>

  <h2>Interrogation Findings ({len(report.findings)})</h2>
  {findings_block}

  <details>
    <summary>Generated Strict Schema (dataclass &amp; Pydantic) + Non-Mutating Repair Diff</summary>
    <pre>{esc(report.repair_diff)}</pre>
    <pre>{esc(report.schema_dataclass)}</pre>
    <pre>{esc(report.schema_pydantic)}</pre>
  </details>
</div>

<script>
let currentStatus = 'ALL';
let currentQuery = '';
function applyFilters() {{
  const rows = document.querySelectorAll('#lineage-body tr');
  rows.forEach(row => {{
    const st = row.getAttribute('data-status') || '';
    const key = row.getAttribute('data-key') || '';
    const okStatus = currentStatus === 'ALL' || st === currentStatus;
    const okQuery = !currentQuery || key.includes(currentQuery);
    row.style.display = (okStatus && okQuery) ? '' : 'none';
  }});
}}
function setFilter(status, btn) {{
  currentStatus = status;
  document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  applyFilters();
}}
function setSearch(q) {{
  currentQuery = (q || '').trim().toLowerCase();
  applyFilters();
}}
</script>
</body>
</html>
"""
