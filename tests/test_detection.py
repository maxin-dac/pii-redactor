import pandas as pd
import pytest

from core.detection import analyze, qi_columns, sensitive_columns


def test_email_phone_detected():
    df = pd.DataFrame(
        {
            "mail": ["a@b.fr", "c@d.com", "e@f.org", "g@h.net"],
            "tel_mobile": ["06 12 34 56 78", "07 22 33 44 55", "06 11 22 33 44", "07 88 99 00 11"],
            "age": [30, 41, 52, 33],
        }
    )
    dets = {d.column: d for d in analyze(df)}
    assert dets["mail"].category == "email"
    assert dets["tel_mobile"].category == "phone"
    assert dets["mail"].suggested == "mask"
    assert dets["tel_mobile"].suggested == "mask"


def test_iso_datetime_not_phone():
    df = pd.DataFrame(
        {"horodatage": ["2024-01-01T10:30:00", "2024-01-02T11:45:00",
                         "2024-01-03T09:15:00", "2024-01-04T16:20:00"]}
    )
    dets = {d.column: d for d in analyze(df)}
    assert dets["horodatage"].category == "none"


def test_name_regex_anchored():
    df = pd.DataFrame(
        {"name": ["Jean Dupont", "Marie Martin", "Lou Bernard", "Anna Garcia"]}
    )
    dets = {d.column: d for d in analyze(df)}
    assert dets["name"].category == "name"
    assert dets["name"].suggested == "pseudonymize"


def test_quasi_identifier_flagged():
    # realistic sizes: repeated values, as in a real dataset
    df = pd.DataFrame(
        {
            "code_postal": ["75001"] * 12 + ["69001"] * 12,
            "ville": ["Paris"] * 12 + ["Lyon"] * 12,
            "age": [30, 41, 52, 33, 27, 38] * 4,
        }
    )
    dets = analyze(df)
    qis = qi_columns(dets)
    assert "code_postal" in qis
    assert "ville" in qis
    assert "age" in qis


def test_sensitive_columns_exclude_none():
    df = pd.DataFrame(
        {"a": [1, 2, 3, 4], "mail": ["a@b.fr", "c@d.fr", "e@f.fr", "g@h.fr"]}
    )
    dets = analyze(df)
    sensitive = sensitive_columns(dets)
    assert "mail" in sensitive
    assert "a" not in sensitive
