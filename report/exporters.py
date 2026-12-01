"""PII Redactor - protection report builders and exporters."""
from __future__ import annotations

import html
import json
from dataclasses import asdict
from typing import Any

from core.detection import ColumnRisk
from core.redaction import RedactionLog


def detections_to_dicts(detections: list[ColumnRisk]) -> list[dict[str, Any]]:
    return [asdict(d) for d in detections]


def logs_to_dicts(logs: list[RedactionLog]) -> list[dict[str, Any]]:
    return [asdict(l) for l in logs]


def build_payload(
    filename: str,
    rows_before: int,
    rows_after: int,
    detections_before: list[ColumnRisk],
    detections_after: list[ColumnRisk],
    plan: list[dict],
    logs: list[RedactionLog],
    k_before: dict | None,
    k_after: dict | None,
) -> dict[str, Any]:
    return {
        "filename": filename,
        "rows_before": rows_before,
        "rows_after": rows_after,
        "detections_before": detections_to_dicts(detections_before),
        "detections_after": detections_to_dicts(detections_after),
        "protected_columns": len([p for p in plan if p.get("technique") != "drop_column"]),
        "dropped_columns": [p.get("column") for p in plan if p.get("technique") == "drop_column"],
        "suppressed_rows": rows_before - rows_after,
        "plan": plan,
        "logs": logs_to_dicts(logs),
        "k_before": k_before,
        "k_after": k_after,
    }


def _txt(value):
    return "" if value is None else str(value)


def _md(value):
    s = _txt(value)
    s = s.replace("\\", "\\\\")
    s = s.replace("\r\n", "<br>").replace("\r", "<br>").replace("\n", "<br>")
    s = s.replace("|", "\\|")
    return s


def export_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=True, default=str)


def export_markdown(payload: dict[str, Any]) -> str:
    p = payload
    lines: list[str] = []
    lines.append("# PII Redaction Report")
    lines.append("")
    lines.append("## Dataset")
    lines.append("")
    lines.append(f"- file: {_md(p.get('filename', '-'))}")
    lines.append(f"- rows: {p.get('rows_before', 0)} before, {p.get('rows_after', 0)} after")
    lines.append(f"- protected columns: {p.get('protected_columns', 0)}")
    if p.get("dropped_columns"):
        lines.append(f"- dropped columns: {', '.join(_md(c) for c in p['dropped_columns'])}")
    lines.append(f"- suppressed rows: {p.get('suppressed_rows', 0)}")
    lines.append("")
    lines.append("## Protection plan")
    lines.append("")
    lines.append("| column | technique | detail |")
    lines.append("| --- | --- | --- |")
    for log in p.get("logs", []):
        lines.append(f"| {_md(log['column'])} | {_md(log['technique'])} | {_md(log['detail'])} |")
    lines.append("")
    for phase, key in (("Before redaction", "k_before"), ("After redaction", "k_after")):
        k = p.get(key)
        if k:
            lines.append(f"## k-anonymity {phase.lower()}")
            lines.append("")
            lines.append(f"- quasi-identifiers: {', '.join(_md(q) for q in k.get('qis', []))}")
            lines.append(f"- k_min: {k.get('k_min')} (target {k.get('threshold', '-')})")
            lines.append(f"- unique rows: {k.get('frac_unique', 0):.1%}")
            lines.append("")
    lines.append("## Remaining detections")
    lines.append("")
    remaining = [
        d for d in p.get("detections_after", [])
        if d.get("category") not in (None, "none")
    ]
    if remaining:
        for d in remaining:
            lines.append(f"- {_md(d['column'])}: {d['category']} ({d['confidence']})")
    else:
        lines.append("- none")
    lines.append("")
    return "\n".join(lines)


_CSS = (
    "*{box-sizing:border-box;margin:0;padding:0}"
    "body{font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;"
    "background:#f5f7fb;color:#1f2937;line-height:1.5}"
    "header{background:#2f6bed;color:#fff;padding:18px 28px}"
    "header h1{font-size:20px;font-weight:700}"
    "main{max-width:1100px;margin:0 auto;padding:24px 28px}"
    "section{background:#fff;border:1px solid #e5e7eb;border-radius:10px;"
    "padding:18px 20px;margin-bottom:18px}"
    "h2{font-size:15px;font-weight:700;margin-bottom:12px;color:#111827}"
    "table{width:100%;border-collapse:collapse;font-size:13px}"
    "th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #eef0f4;vertical-align:top}"
    "th{color:#6b7280;font-weight:600;text-transform:uppercase;font-size:11px;letter-spacing:.04em}"
    "code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px;"
    "background:#f3f4f6;padding:1px 5px;border-radius:4px}"
)


def _esc(value) -> str:
    return html.escape(_txt(value))


def export_html(payload: dict[str, Any]) -> str:
    p = payload
    out: list[str] = []
    out.append('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">')
    out.append('<meta name="viewport" content="width=device-width, initial-scale=1">')
    out.append(f"<title>PII Redaction Report</title><style>{_CSS}</style></head><body>")
    out.append("<header><h1>PII Redaction Report</h1></header><main>")

    out.append("<section><h2>Dataset</h2>")
    out.append(
        f"<p>file <code>{_esc(p.get('filename'))}</code> - "
        f"{p.get('rows_before', 0)} rows before, {p.get('rows_after', 0)} after - "
        f"{p.get('protected_columns', 0)} columns protected - "
        f"{p.get('suppressed_rows', 0)} rows suppressed</p></section>"
    )

    out.append("<section><h2>Protection plan</h2><table><thead><tr>"
               "<th>column</th><th>technique</th><th>detail</th></tr></thead><tbody>")
    for log in p.get("logs", []):
        out.append(
            f"<tr><td><code>{_esc(log['column'])}</code></td>"
            f"<td>{_esc(log['technique'])}</td><td>{_esc(log['detail'])}</td></tr>"
        )
    out.append("</tbody></table></section>")

    for phase, key in (("Before redaction", "k_before"), ("After redaction", "k_after")):
        k = p.get(key)
        if k:
            out.append(f"<section><h2>k-anonymity - {phase}</h2>")
            out.append(
                f"<p>quasi-identifiers: <code>{_esc(', '.join(k.get('qis', [])))}</code> - "
                f"k_min = <b>{k.get('k_min')}</b> (target {k.get('threshold', '-')}) - "
                f"unique rows {k.get('frac_unique', 0):.1%}</p></section>"
            )

    remaining = [d for d in p.get("detections_after", []) if d.get("category") != "none"]
    out.append("<section><h2>Remaining detections</h2>")
    if remaining:
        out.append("<ul>")
        for d in remaining:
            out.append(f"<li><code>{_esc(d['column'])}</code>: "
                       f"{_esc(d['category'])} ({d.get('confidence')})</li>")
        out.append("</ul>")
    else:
        out.append("<p>none</p>")
    out.append("</section>")

    out.append("</main></body></html>")
    return "".join(out)


def export_report(payload: dict[str, Any], fmt: str) -> str:
    f = _txt(fmt).lower()
    if f == "json":
        return export_json(payload)
    if f in ("md", "markdown"):
        return export_markdown(payload)
    if f == "html":
        return export_html(payload)
    raise ValueError(f"unknown export format: {fmt}")
