from __future__ import annotations

import pathlib
from urllib.parse import quote

import pandas as pd
import streamlit as st

from core.detection import analyze, qi_columns, sensitive_columns
from core.io import read_csv_bytes
from core.k_anonymity import enforce_k_anonymity, k_anonymity
from core.redaction import TECHNIQUES, RedactionLog, apply_plan
from report.exporters import build_payload, export_report
from i18n.catalog import t
from ui.components import (
    card,
    esc,
    info_box,
    kv_grid,
    ok_box,
    page_header,
    render_detection_table,
    render_k_report,
    render_logs,
    section,
    warn_box,
)
from ui.nav import render_topbar
from ui.theme import load_css


ROOT = pathlib.Path(__file__).resolve().parent
MAX_ROWS = 200_000
K_TARGET_DEFAULT = 5

_FAV_BODY = (
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'>"
    "<rect width='24' height='24' rx='6' fill='#4f46e5'/>"
    "<g fill='none' stroke='#ffffff' stroke-width='1.8' "
    "stroke-linecap='round' stroke-linejoin='round'>"
    "<path d='M12 4.5l5.5 2.4v4.1c0 3.5-2.3 6-5.5 7-3.2-1-5.5-3.5-5.5-7V6.9z'/>"
    "<rect x='9.7' y='11' width='4.6' height='3.4' rx='0.9'/>"
    "<path d='M10.6 11V9.9a1.4 1.4 0 0 1 2.8 0V11'/>"
    "</g></svg>"
)
FAVICON = "data:image/svg+xml," + quote(_FAV_BODY, safe="")


def _read_version() -> str:
    try:
        return (ROOT / "VERSION").read_text(encoding="utf-8").strip()
    except OSError:
        return "0.0.0"


VERSION = _read_version()


def init_state() -> None:
    s = st.session_state
    s.setdefault("lang", "en")
    s.setdefault("nav_view", "home")
    s.setdefault("df", None)
    s.setdefault("filename", None)
    s.setdefault("detections", None)
    s.setdefault("k_before", None)
    s.setdefault("plan", {})
    s.setdefault("salt", "suite-salt")
    s.setdefault("k_target", K_TARGET_DEFAULT)
    s.setdefault("enforce_k", True)
    s.setdefault("redacted", None)
    s.setdefault("logs", None)
    s.setdefault("k_after", None)
    s.setdefault("detections_after", None)
    s.setdefault("_trunc_note", None)
    s.setdefault("_meta", {})


def require_df() -> bool:
    if st.session_state.df is None:
        warn_box(t("err_nofile", st.session_state.lang))
        return False
    return True


def require_detections() -> bool:
    if st.session_state.detections is None:
        warn_box(t("err_nodetect", st.session_state.lang))
        return False
    return True


def require_result() -> bool:
    if st.session_state.redacted is None:
        warn_box(t("err_noplan", st.session_state.lang))
        return False
    return True


def _run_detection() -> None:
    s = st.session_state
    s.detections = analyze(s.df)
    qis = qi_columns(s.detections)
    s.k_before = k_anonymity(s.df, qis, threshold=int(s.k_target))
    s.plan = {
        d.column: d.suggested or "mask"
        for d in s.detections
        if d.category != "none"
    }


def page_home() -> None:
    lang = st.session_state.lang
    s = st.session_state

    page_header(t("home_title", lang), t("home_sub", lang))

    section(t("home_how", lang))
    steps = "".join(
        f"<li>{esc(t(k, lang)).replace('**', '<b>')}</li>"
        for k in ("home_s1", "home_s2", "home_s3")
    )
    card(f"<ol>{steps}</ol>")

    section(t("home_status", lang))
    n_sensitive = (
        len(sensitive_columns(s.detections)) if s.detections is not None else "-"
    )
    kv_grid(
        [
            (t("st_rows", lang), len(s.df) if s.df is not None else "-"),
            (t("st_cols", lang), len(s.df.columns) if s.df is not None else "-"),
            (t("st_detected", lang), n_sensitive),
            (t("st_applied", lang), t("yes", lang) if s.redacted is not None else t("st_missing", lang)),
        ]
    )

    if s.df is None:
        warn_box(t("st_notloaded", lang))
    else:
        ok_box(t("st_ready", lang))


def page_import() -> None:
    lang = st.session_state.lang
    s = st.session_state

    page_header(t("imp_title", lang), t("imp_sub", lang))

    with st.expander(t("imp_ioopts", lang), expanded=False):
        max_rows = st.number_input(
            t("opt_max_rows", lang), min_value=100, max_value=2_000_000,
            value=int(s.get("opt_max_rows", MAX_ROWS)), step=10_000,
            help=t("opt_max_rows_help", lang), key="opt_max_rows",
        )
        sep_map = {
            "sep_auto": "auto", "sep_comma": ",", "sep_semicolon": ";",
            "sep_tab": "\t", "sep_pipe": "|",
        }
        sep_label = st.selectbox(
            t("opt_separator", lang), list(sep_map.keys()), index=0,
            help=t("opt_separator_help", lang), key="opt_sep_label",
        )
        enc_value = st.selectbox(
            t("opt_encoding", lang),
            ["auto", "utf-8", "utf-8-sig", "latin1", "cp1252"], index=0,
            help=t("opt_encoding_help", lang), key="opt_enc",
        )

    up = st.file_uploader(t("imp_upload", lang), type=["csv"], key="uploader")

    if up is not None:
        # re-ingest only on a new file or new read options: an ordinary rerun
        # must not wipe the detection / redaction state
        upload_id = getattr(up, "file_id", None) or (up.name, up.size)
        full_id = (upload_id, int(max_rows), sep_map[sep_label], enc_value)
        if s.get("_upload_id") != full_id:
            df, truncated, enc, delim = read_csv_bytes(
                up.getvalue(), max_rows=int(max_rows),
                sep=sep_map[sep_label], encoding=enc_value,
            )
            s.df = df
            s.filename = up.name
            s.detections = None
            s.k_before = None
            s.redacted = None
            s["_trunc_note"] = t("imp_truncated", lang, rows=int(max_rows)) if truncated else None
            s["_meta"] = {"enc": enc, "delim": delim}
            s["_upload_id"] = full_id

    if s.df is not None:
        meta = s.get("_meta", {})

        section(t("imp_file", lang))
        kv_grid(
            [
                (t("imp_file", lang), s.filename),
                (t("imp_shape", lang), f"{len(s.df)} x {len(s.df.columns)}"),
                ("encoding", meta.get("enc", "-")),
                ("delimiter", repr(meta.get("delim", ","))),
            ]
        )

        if s.get("_trunc_note"):
            warn_box(s["_trunc_note"])

        b1, b2 = st.columns(2)
        with b1:
            if st.button(t("imp_run", lang), type="primary", use_container_width=True):
                _run_detection()
                st.rerun()
        with b2:
            if st.button(t("imp_reset", lang), use_container_width=True):
                for key in ("df", "filename", "detections", "k_before", "plan",
                            "redacted", "logs", "k_after", "detections_after"):
                    s[key] = None
                s["_trunc_note"] = None
                s["_upload_id"] = None  # let the attached file re-ingest
                st.rerun()

        if s.detections is not None:
            ok_box(t("imp_detected", lang))
        else:
            st.markdown(
                f'<div class="note">{esc(t("imp_notyet", lang))}</div>',
                unsafe_allow_html=True,
            )


def page_detect() -> None:
    lang = st.session_state.lang
    s = st.session_state

    page_header(t("det_title", lang), t("det_sub", lang))

    if not require_df():
        return
    if s.detections is None:
        _run_detection()

    sensitive = [d for d in s.detections if d.category != "none"]
    if not sensitive:
        ok_box(t("det_none", lang))
        return

    section(t("det_sensitive", lang))
    render_detection_table(s.detections, lang)

    if s.k_before:
        render_k_report(s.k_before, t("det_kbaseline", lang))
        st.caption(t("det_qinote", lang))


def page_plan() -> None:
    lang = st.session_state.lang
    s = st.session_state

    page_header(t("plan_title", lang), t("plan_sub", lang))

    if not (require_df() and require_detections()):
        return

    sensitive = [d for d in s.detections if d.category != "none"]
    if not sensitive:
        ok_box(t("plan_nothing", lang))
        return

    c1, c2, c3 = st.columns(3)
    with c1:
        st.text_input(t("plan_salt", lang), value=s.salt, key="salt",
                      help=t("plan_salt_help", lang))
    with c2:
        st.number_input(t("plan_ktarget", lang), min_value=2, max_value=100,
                        value=int(s.k_target), step=1, key="k_target",
                        help=t("plan_ktarget_help", lang))
    with c3:
        st.checkbox(t("plan_enforce", lang), value=bool(s.enforce_k), key="enforce_k")

    rows = []
    for d in sensitive:
        options = [tech for tech in TECHNIQUES]
        default_idx = (
            options.index(s.plan.get(d.column, d.suggested))
            if s.plan.get(d.column, d.suggested) in options else 0
        )
        choice = st.selectbox(
            f"{d.column} ({d.category})",
            options=options,
            index=default_idx,
            key=f"plan_{d.column}",
            format_func=lambda tech: t(f"tech_{tech}", lang),
        )
        s.plan[d.column] = choice
        rows.append({"column": d.column, "category": d.category, "technique": choice})

    if st.button(t("plan_apply", lang), type="primary", use_container_width=True):
        plan = [
            {
                "column": d.column,
                "technique": s.plan[d.column],
                "category": d.category,
            }
            for d in sensitive
        ]
        redacted, logs, suppressed = apply_plan(s.df, plan, salt=s.salt)

        k_after = None
        if s.enforce_k:
            qis = qi_columns(analyze(redacted))
            redacted, applied, k_rep = enforce_k_anonymity(
                redacted, qis, threshold=int(s.k_target)
            )
            for entry in applied:
                logs.append(
                    RedactionLog(entry["column"], "generalize", 0, entry["rule"])
                )
            k_after = k_rep
        else:
            qis = qi_columns(analyze(redacted))
            k_after = k_anonymity(redacted, qis, threshold=int(s.k_target))

        s.redacted = redacted
        s.logs = logs
        s.k_after = k_after
        s.detections_after = analyze(redacted)
        st.rerun()


def page_result() -> None:
    lang = st.session_state.lang
    s = st.session_state

    page_header(t("res_title", lang), t("res_sub", lang))

    if not (require_df() and require_result()):
        return

    kv_grid(
        [
            (t("res_rows", lang), f"{len(s.df)} → {len(s.redacted)}"),
            (t("res_cols", lang), f"{len(s.df.columns)} → {len(s.redacted.columns)}"),
            (t("res_kbefore", lang), s.k_before.get("k_min", "-") if s.k_before else "-"),
            (t("res_kafter", lang), s.k_after.get("k_min", "-") if s.k_after else "-"),
        ]
    )

    if s.k_after:
        target = int(s.k_target)
        k_min = s.k_after.get("k_min")
        if k_min is not None and k_min >= target:
            ok_box(t("res_kreached", lang, k=k_min))
        else:
            warn_box(t("res_kmissed", lang, k=k_min if k_min is not None else "-"))
        render_k_report(s.k_after, t("res_kafter", lang))

    section(t("res_logs", lang))
    if s.logs:
        render_logs(s.logs, lang)

    section(t("res_remaining", lang))
    remaining = [d for d in (s.detections_after or []) if d.category != "none"]
    if remaining:
        render_detection_table(remaining, lang)
    else:
        ok_box(t("res_none", lang))

    section(t("res_preview", lang))
    st.dataframe(s.redacted.head(50), use_container_width=True, hide_index=True)


def page_export() -> None:
    lang = st.session_state.lang
    s = st.session_state

    page_header(t("exp_title", lang), t("exp_sub", lang))

    if not require_result():
        return

    payload = build_payload(
        filename=s.filename or "dataset.csv",
        rows_before=len(s.df),
        rows_after=len(s.redacted),
        detections_before=s.detections or [],
        detections_after=s.detections_after or [],
        plan=[
            {"column": c, "technique": tech, "category": ""}
            for c, tech in (s.plan or {}).items()
        ],
        logs=s.logs or [],
        k_before=s.k_before,
        k_after=s.k_after,
    )

    csv_bytes = s.redacted.to_csv(index=False).encode("utf-8")
    plan_json = export_report({"plan": payload["plan"]}, "json")
    report_json = export_report(payload, "json")
    report_md = export_report(payload, "markdown")
    report_html = export_report(payload, "html")

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        st.download_button(
            t("exp_csv", lang), data=csv_bytes,
            file_name="protected_dataset.csv", mime="text/csv", use_container_width=True,
        )
    with c2:
        st.download_button(
            t("exp_plan", lang), data=plan_json.encode("utf-8"),
            file_name="protection_plan.json", mime="application/json", use_container_width=True,
        )
    with c3:
        st.download_button(
            t("exp_json", lang), data=report_json.encode("utf-8"),
            file_name="redaction_report.json", mime="application/json", use_container_width=True,
        )
    with c4:
        st.download_button(
            t("exp_md", lang), data=report_md.encode("utf-8"),
            file_name="redaction_report.md", mime="text/markdown", use_container_width=True,
        )
    with c5:
        st.download_button(
            t("exp_html", lang), data=report_html.encode("utf-8"),
            file_name="redaction_report.html", mime="text/html", use_container_width=True,
        )


ROUTES = {
    "home": page_home,
    "import": page_import,
    "detect": page_detect,
    "plan": page_plan,
    "result": page_result,
    "export": page_export,
}


def main() -> None:
    st.set_page_config(
        page_title="PII Redactor",
        page_icon=FAVICON,
        layout="wide",
        initial_sidebar_state="expanded",
    )

    init_state()
    load_css()
    view = render_topbar(VERSION)
    ROUTES[view]()


if __name__ == "__main__":
    main()
