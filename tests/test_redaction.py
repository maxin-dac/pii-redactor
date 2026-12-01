import pandas as pd
import pytest

from core.redaction import (
    apply_plan,
    mask_value,
    pseudonymize_value,
    redact_column,
    tokenize_value,
)


def test_mask_email_keeps_structure_hidden():
    assert mask_value("jean.dupont@acme.fr", "email") == "j***@***.fr"


def test_mask_phone_hides_middle():
    assert mask_value("06 12 34 56 78", "phone") == "06*****678"


def test_mask_name():
    assert mask_value("Jean Dupont", "name") == "J***"


def test_tokenize_deterministic_and_stable():
    a = tokenize_value("jean@b.fr", "salt-1")
    b = tokenize_value("jean@b.fr", "salt-1")
    c = tokenize_value("jean@b.fr", "salt-2")
    assert a == b
    assert a != c
    assert a.startswith("tok_") and len(a) == 20


def test_pseudonymize_same_input_same_fake():
    seen = {}
    a = pseudonymize_value("Jean Dupont", "name", "s", seen)
    b = pseudonymize_value("Jean Dupont", "name", "s", {})
    assert a == b
    c = pseudonymize_value("Marie Martin", "name", "s", seen)
    assert a != c


def test_pseudonymize_email_format():
    fake = pseudonymize_value("x@y.z", "email", "s", {})
    assert fake.endswith("@example.org")
    assert "@" in fake


def test_generalize_postal_code():
    s = pd.Series(["75001", "69003", "33000"], name="code_postal")
    out, log = redact_column(s, "generalize", "quasi_id", "salt")
    assert out.tolist() == ["75", "69", "33"]
    assert log.technique == "generalize"


def test_generalize_age_band():
    s = pd.Series([34, 41, 8, 76], name="age")
    out, _ = redact_column(s, "generalize", "quasi_id", "salt")
    assert out.tolist() == ["30", "40", "0", "70"]


def test_suppress_rows_drops_rows():
    df = pd.DataFrame({"ssn": ["123-45-6789", None, "987-65-4321"], "x": [1, 2, 3]})
    plan = [{"column": "ssn", "technique": "suppress_rows", "category": "id"}]
    out, logs, suppressed = apply_plan(df, plan)
    assert len(out) == 1
    assert len(suppressed) == 2
    assert logs[0].technique == "suppress_rows"


def test_apply_plan_drop_column():
    df = pd.DataFrame({"health_note": ["cancer", "diabetes"], "age": [40, 50]})
    plan = [{"column": "health_note", "technique": "drop_column", "category": "health"}]
    out, logs, _ = apply_plan(df, plan)
    assert "health_note" not in out.columns
    assert "age" in out.columns


def test_apply_plan_mask_token():
    df = pd.DataFrame(
        {"mail": ["a@b.fr", "c@d.fr"], "uid": ["id-1", "id-2"]}
    )
    plan = [
        {"column": "mail", "technique": "mask", "category": "email"},
        {"column": "uid", "technique": "tokenize", "category": "id"},
    ]
    out, logs, _ = apply_plan(df, plan, salt="s")
    assert out["mail"].tolist() == ["a***@***.fr", "c***@***.fr"]
    assert out["uid"].tolist() == [tokenize_value("id-1", "s"), tokenize_value("id-2", "s")]


def test_apply_plan_masked_values_do_not_leak_original():
    df = pd.DataFrame({"tel": ["0612345678", "0687654321"]})
    out, _, _ = apply_plan(df, [{"column": "tel", "technique": "mask", "category": "phone"}])
    assert "0612345678" not in out["tel"].tolist()
    assert "0687654321" not in out["tel"].tolist()


def test_unknown_technique_raises():
    with pytest.raises(ValueError):
        redact_column(pd.Series([1]), "nope")
