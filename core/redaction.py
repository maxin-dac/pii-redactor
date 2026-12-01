"""PII Redactor - redaction techniques.

Every technique is deterministic: the same input value plus the same salt
always produces the same output, so redacted datasets stay joinable across
runs and across columns (tokenize), or realistic-looking (pseudonymize).
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

import pandas as pd


TECHNIQUES = ("mask", "generalize", "tokenize", "pseudonymize", "suppress_rows", "drop_column")

_FIRST_NAMES = ["Alex", "Sam", "Camille", "Lou", "Robin", "Claire", "Jules", "Marion",
                "Noa", "Léa", "Evan", "Chloé", "Louis", "Emma", "Hugo", "Anna"]
_LAST_NAMES = ["Martin", "Bernard", "Dubois", "Thomas", "Robert", "Richard", "Petit",
                "Durand", "Leroy", "Moreau", "Simon", "Laurent", "Michel", "Garcia"]
_STREETS = ["rue des Lilas", "avenue de la Gare", "rue Victor Hugo",
            "boulevard du Parc", "allée des Peupliers", "rue de la Mairie"]


@dataclass
class RedactionLog:
    column: str
    technique: str
    values_changed: int = 0
    detail: str = ""
    params: dict = field(default_factory=dict)


def _stable_int(value: str, salt: str, modulo: int) -> int:
    digest = hashlib.sha256(f"{salt}|{value}".encode("utf-8")).hexdigest()
    return int(digest[:12], 16) % modulo


# ----------------------------------------------------------------- mask

def mask_value(value, category: str):
    s = str(value)
    if category == "email" and "@" in s:
        u, d = s.split("@", 1)
        tld = d.split(".")[-1] if "." in d else "example"
        return f"{u[:1]}***@***.{tld}"
    if category == "phone":
        digits = re.sub(r"\D", "", s)
        if len(digits) >= 5:
            return digits[:2] + "*" * (len(digits) - 5) + digits[-3:]
        return "***"
    if category in ("name", "address"):
        return s[:1] + "***"
    if category == "date" or category == "quasi_id":
        return s[:4] + "-**-**" if re.match(r"^\d{4}-", s) else "***"
    return "***"


# ----------------------------------------------------------- generalize

_GEN_RULES: list[tuple[str, str, object]] = [
    (r"(naissance|dob|birth|date_?nais)",
     "year",
     lambda s: pd.to_datetime(s, errors="coerce").dt.year.astype("string")),
    (r"(code_?postal|zip|\bcp\b)",
     "zip2",
     lambda s: s.astype(str).str.extract(r"(\d{2})")[0]),
    (r"(\bage\b|age_)",
     "ageband",
     lambda s: (pd.to_numeric(s, errors="coerce") // 10 * 10).astype("string")),
    (r"(adresse|address|rue|street|avenue|av\.|boulevard|bd|chemin|allée|allee)",
     "street_type",
     lambda s: s.astype(str).str.extract(r"^\s*\d+\b[\s.,]*([A-Za-zÀ-ÿ]+)")[0].str.lower()),
    (r"(ville|city|town|commune)", "ville3",
     lambda s: s.astype(str).str[:3]),
    (r"(region|departement|dept)", "region2",
     lambda s: s.astype(str).str[:2]),
]


def generalize_series(series: pd.Series, column: str) -> pd.Series:
    """Generalize a quasi-identifier toward a coarser but still useful value."""
    cn = column.lower()
    for pat, rule, fn in _GEN_RULES:
        if re.search(pat, cn):
            try:
                return fn(series).astype("string")
            except Exception:
                return pd.Series([None] * len(series), index=series.index, dtype="string")
    # fallback: keep the first character only
    return series.astype(str).str[:1].astype("string")


# ------------------------------------------------------------ tokenize

def tokenize_value(value, salt: str) -> str:
    digest = hashlib.sha256(f"tok|{salt}|{str(value)}".encode("utf-8")).hexdigest()
    return f"tok_{digest[:16]}"


# -------------------------------------------------------- pseudonymize

def pseudonymize_value(value, category: str, salt: str, seen: dict) -> str:
    """Deterministic fake replacement: equal inputs give equal fakes."""
    key = f"{category}|{value}"
    if key in seen:
        return seen[key]
    n = _stable_int(str(value), salt, 10_000_000)
    if category == "email":
        first = _FIRST_NAMES[n % len(_FIRST_NAMES)].lower()
        last = _LAST_NAMES[(n // 7) % len(_LAST_NAMES)].lower()
        fake = f"{first}.{last}{n % 97}@example.org"
    elif category == "phone":
        fake = f"06 {n % 100:02d} {n // 100 % 100:02d} {(n // 10000) % 100:02d} {n % 100:02d}"
    elif category == "name":
        first = _FIRST_NAMES[n % len(_FIRST_NAMES)]
        last = _LAST_NAMES[(n // 11) % len(_LAST_NAMES)]
        fake = f"{first} {last}"
    elif category == "address":
        fake = f"{n % 300 + 1} {_STREETS[(n // 13) % len(_STREETS)]}"
    elif category == "quasi_id":
        fake = str((n % 90) + 10)
    else:
        fake = f"ref-{n:07d}"
    seen[key] = fake
    return fake


# ------------------------------------------------------------- driver

def redact_column(
    series: pd.Series,
    technique: str,
    category: str = "",
    salt: str = "salt",
) -> tuple[pd.Series, RedactionLog]:
    """Apply one technique to one column. Returns (new series, log entry)."""
    log = RedactionLog(column=str(series.name), technique=technique)

    if technique == "drop_column":
        log.detail = "column dropped"
        return series, log

    if technique == "suppress_rows":
        # rows carrying a value in this direct-identifier column are removed
        non_null = series.notna()
        log.values_changed = int(non_null.sum())
        log.detail = "rows with a value suppressed"
        return series, log

    if technique == "mask":
        out = series.map(lambda v: None if pd.isna(v) else mask_value(v, category or "generic"))
        log.values_changed = int(out.notna().sum())
        log.detail = f"masked as category '{category or 'generic'}'"
        return out.astype("string"), log

    if technique == "generalize":
        out = generalize_series(series, str(series.name))
        log.values_changed = int(out.notna().sum())
        log.detail = "generalized (coarser value)"
        return out, log

    if technique == "tokenize":
        out = series.map(lambda v: None if pd.isna(v) else tokenize_value(v, salt))
        log.values_changed = int(out.notna().sum())
        log.detail = "deterministic token (sha256, salted)"
        return out.astype("string"), log

    if technique == "pseudonymize":
        seen: dict = {}
        out = series.map(
            lambda v: None if pd.isna(v) else pseudonymize_value(v, category or "generic", salt, seen)
        )
        log.values_changed = int(out.notna().sum())
        log.detail = "deterministic fake value"
        return out.astype("string"), log

    raise ValueError(f"unknown technique: {technique}")


def apply_plan(
    df: pd.DataFrame,
    plan: list[dict],
    salt: str = "salt",
) -> tuple[pd.DataFrame, list[RedactionLog], list[int]]:
    """Apply a protection plan (list of {column, technique, category}).

    Returns (redacted df, logs, suppressed row positions). drop_column
    removes columns; suppress_rows removes rows by position.
    """
    out = df.copy()
    logs: list[RedactionLog] = []
    suppressed: set[int] = set()
    drop_cols: list[str] = []

    for step in plan:
        column = step.get("column")
        technique = step.get("technique", "")
        category = step.get("category", "")
        if column is None or column not in out.columns:
            continue
        if technique == "drop_column":
            drop_cols.append(column)
            logs.append(RedactionLog(column, technique, 0, "column dropped"))
            continue

        new_series, log = redact_column(out[column], technique, category, salt)
        logs.append(log)

        if technique == "suppress_rows":
            non_null = out[column].notna()
            suppressed.update(int(i) for i in non_null[non_null].index)
        else:
            out[column] = new_series

    if drop_cols:
        out = out.drop(columns=drop_cols)
    if suppressed:
        out = out.drop(index=sorted(suppressed)).reset_index(drop=True)

    return out, logs, sorted(suppressed)
