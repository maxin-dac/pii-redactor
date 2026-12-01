"""PII Redactor - UI components (suite base + detection/plan renders)."""
from __future__ import annotations

import html
from typing import Any, Iterable

import pandas as pd
import streamlit as st

from i18n.catalog import t


_WARN_SVG = (
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" '
    'stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M12 3l9 16H3z"/><path d="M12 10v4"/><path d="M12 17l.01 0"/></svg>'
)

_OK_SVG = (
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" '
    'stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M5 12l4 4 10-10"/></svg>'
)


def esc(value: Any) -> str:
    return html.escape(str(value))


def page_header(title: str, subtitle: str = "") -> None:
    st.markdown(
        f'<div class="pg-h"><h1>{esc(title)}</h1><p>{esc(subtitle)}</p></div>',
        unsafe_allow_html=True,
    )


def section(title: str) -> None:
    st.markdown(f'<div class="sec-h">{esc(title)}</div>', unsafe_allow_html=True)


def card(inner_html: str) -> None:
    st.markdown(f'<div class="card">{inner_html}</div>', unsafe_allow_html=True)


def kv_grid(items: Iterable[tuple[str, Any]]) -> None:
    cells = "".join(
        f'<div class="kvcell"><div class="k">{esc(k)}</div><div class="v">{esc(v)}</div></div>'
        for k, v in items
    )
    st.markdown(f'<div class="kvgrid">{cells}</div>', unsafe_allow_html=True)


def warn_box(message: str) -> None:
    st.markdown(
        f'<div class="warnbox">{_WARN_SVG}<span>{esc(message)}</span></div>',
        unsafe_allow_html=True,
    )


def ok_box(message: str) -> None:
    st.markdown(
        f'<div class="okbox">{_OK_SVG}<span>{esc(message)}</span></div>',
        unsafe_allow_html=True,
    )


def info_box(message: str) -> None:
    st.markdown(
        f'<div class="infobox"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="M12 16v-4"/><path d="M12 8h.01"/></svg><span>{esc(message)}</span></div>',
        unsafe_allow_html=True,
    )


def err_box(message: str) -> None:
    st.markdown(
        f'<div class="errbox"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="10"/><path d="m15 9-6 6"/><path d="m9 9 6 6"/></svg><span>{esc(message)}</span></div>',
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------- app-specific

def render_detection_table(detections, lang: str) -> None:
    rows = []
    for d in detections:
        rows.append(
            {
                "column": d.column,
                "category": d.category,
                "confidence": d.confidence,
                "quasi-id": t("yes", lang) if d.is_quasi_id else "-",
                "inline PII": t("yes", lang) if d.has_inline_pii else "-",
                "examples": ", ".join(d.examples_masked[:3]) or "-",
                "suggested": t(f"tech_{d.suggested}", lang) if d.suggested else "-",
            }
        )
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def render_k_report(k: dict | None, title: str) -> None:
    if not k:
        return
    section(title)
    worst = k.get("worst_combinations", {})
    rows = [
        {"combination": label, "rows": size}
        for label, size in list(worst.items())[:10]
    ]
    df = pd.DataFrame(
        {
            "k_min": [k.get("k_min")],
            "target": [k.get("threshold", 5)],
            "unique rows": [f"{k.get('frac_unique', 0):.1%}"],
        }
    )
    st.dataframe(df, use_container_width=True, hide_index=True)
    if rows:
        st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)


def render_logs(logs, lang: str) -> None:
    rows = [
        {
            "column": log.column,
            "technique": t(f"tech_{log.technique}", lang),
            "detail": log.detail,
            "values": log.values_changed,
        }
        for log in logs
    ]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
