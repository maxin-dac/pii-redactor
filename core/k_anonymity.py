"""PII Redactor - k-anonymity measurement and enforcement.

Same k-anonymity semantics as privacy-risk-lens (measure on the QI set,
report worst combinations as real value tuples), plus progressive
generalization: generalize QI columns one level at a time until k_min
reaches the target or both levels are exhausted.
"""
from __future__ import annotations

import re

import pandas as pd


def _combo_label(qis, key):
    if not isinstance(key, tuple):
        key = (key,)
    parts = []
    for col, val in zip(qis, key):
        text = str(val)
        if len(text) > 24:
            text = text[:24] + "…"
        parts.append(f"{col}={text}")
    return " · ".join(parts)


def _worst_labels(qis, worst):
    combos = {}
    for key, size in worst.items():
        label = _combo_label(qis, key)
        base, n = label, 2
        while label in combos:
            label = f"{base} ({n})"
            n += 1
        combos[label] = int(size)
    return combos


def k_anonymity(df: pd.DataFrame, qis: list[str], threshold: int = 5):
    if not qis or not len(df):
        return None
    qis = [q for q in qis if q in df.columns]
    if not qis:
        return None
    sub = df[qis]
    sizes = sub.groupby(qis, dropna=False, sort=False).size()
    k_min = int(sizes.min())
    frac_unique = float(sizes[sizes == 1].sum() / len(sub))
    if k_min < threshold:
        risk = "eleve"
    elif k_min < 2 * threshold:
        risk = "moyen"
    else:
        risk = "faible"
    worst = sizes[sizes < threshold].sort_values().head(10)
    return {
        "qis": qis,
        "k_min": k_min,
        "frac_unique": frac_unique,
        "risk": risk,
        "threshold": threshold,
        "worst_combinations": _worst_labels(qis, worst),
    }


# Progressive generalization levels: (pattern, [(rule, fn), (rule, fn)])
_GEN_LEVELS = [
    (
        r"(naissance|dob|birth|date_?nais)",
        [
            ("year", lambda s: pd.to_datetime(s, errors="coerce").dt.year.astype("string")),
            ("year5", lambda s: (pd.to_datetime(s, errors="coerce").dt.year // 5 * 5).astype("string")),
        ],
    ),
    (
        r"(code_?postal|zip|\bcp\b)",
        [
            ("zip2", lambda s: s.astype(str).str.extract(r"(\d{2})")[0].astype("string")),
            ("zip1", lambda s: s.astype(str).str.extract(r"(\d{1})")[0].astype("string")),
        ],
    ),
    (
        r"(\bage\b|age_)",
        [
            ("ageband10", lambda s: (pd.to_numeric(s, errors="coerce") // 10 * 10).astype("string")),
            ("ageband20", lambda s: (pd.to_numeric(s, errors="coerce") // 20 * 20).astype("string")),
        ],
    ),
    (
        r"(ville|city|town|commune)",
        [
            ("ville3", lambda s: s.astype(str).str[:3]),
            ("ville1", lambda s: s.astype(str).str[:1]),
        ],
    ),
    (
        r"(region|departement|dept)",
        [
            ("region2", lambda s: s.astype(str).str[:2]),
            ("region1", lambda s: s.astype(str).str[:1]),
        ],
    ),
    (
        r"(adresse|address|rue|street|avenue|av\.|boulevard|bd|chemin|allée|allee)",
        [
            ("street_type", lambda s: s.astype(str).str.extract(
                r"^\s*\d+\b[\s.,]*([A-Za-zÀ-ÿ]+)")[0].str.lower().astype("string")),
            ("street_present", lambda s: s.astype(str).map(
                lambda v: "adresse" if str(v).strip() else None).astype("string")),
        ],
    ),
]


def _apply_level(df: pd.DataFrame, qis: list[str], level: int) -> list[dict]:
    """Apply generalization level (0 = fine, 1 = coarse) to matching QI columns."""
    applied = []
    for column in qis:
        cn = column.lower()
        for pat, rules in _GEN_LEVELS:
            if re.search(pat, cn) and level < len(rules):
                rule, fn = rules[level]
                try:
                    df[column] = fn(df[column])
                    applied.append({"column": column, "rule": rule})
                except Exception:
                    continue
                break
    return applied


def enforce_k_anonymity(
    df: pd.DataFrame,
    qis: list[str],
    threshold: int = 5,
) -> tuple[pd.DataFrame, list[dict], dict]:
    """Generalize QI columns progressively until k_min >= threshold.

    Returns (generalized df, applied rules, k report). When both levels
    are exhausted and k is still below target, the achieved k is reported
    so the UI can recommend row suppression instead.
    """
    out = df.copy()
    applied: list[dict] = []
    report = k_anonymity(out, qis, threshold) or {
        "k_min": None, "threshold": threshold, "qis": qis,
        "worst_combinations": {}, "frac_unique": 0.0, "risk": "inconnu",
    }

    for level in (0, 1):
        if report and report["k_min"] is not None and report["k_min"] >= threshold:
            break
        applied += _apply_level(out, qis, level)
        report = k_anonymity(out, qis, threshold) or report

    return out, applied, report
