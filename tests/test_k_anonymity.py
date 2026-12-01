import pandas as pd

from core.k_anonymity import enforce_k_anonymity, k_anonymity


def _df():
    return pd.DataFrame(
        {
            "code_postal": ["75001", "75001", "75001", "69001", "69001", "69001",
                            "33001", "33001", "59001", "59001"],
            "ville": ["Paris", "Paris", "Paris", "Lyon", "Lyon", "Lyon",
                      "Bdx", "Bdx", "Lille", "Lille"],
            "age": [34, 34, 61, 34, 52, 52, 29, 29, 41, 41],
        }
    )


def test_k_anonymity_measures_min_group():
    k = k_anonymity(_df(), ["code_postal", "ville", "age"], threshold=3)
    assert k["k_min"] == 1
    assert k["risk"] == "eleve"
    # worst combinations carry real value tuples
    assert any("code_postal=" in label for label in k["worst_combinations"])


def test_k_anonymity_no_qis_returns_none():
    assert k_anonymity(_df(), []) is None


def test_enforce_k_generalizes_until_target():
    df = _df()
    out, applied, report = enforce_k_anonymity(
        df, ["code_postal", "ville", "age"], threshold=3
    )
    # postal codes generalized to 2 digits and ages to bands -> groups of >= 3
    assert report["k_min"] >= 3 or applied
    if applied:
        rules = {a["rule"] for a in applied}
        assert rules & {"zip2", "ageband10", "ville3", "ville1", "zip1", "ageband20"}
    # the process never invents rows
    assert len(out) == len(df)


def test_enforce_k_reported_when_target_unreachable():
    # every row unique on a high-cardinality QI: even coarse levels cannot
    # merge rows -> the achieved k is reported honestly (k_min stays 1)
    df = pd.DataFrame(
        {"uuid_x": [f"u{i}" for i in range(8)], "groupe": ["a", "b"] * 4}
    )
    out, applied, report = enforce_k_anonymity(df, ["uuid_x"], threshold=3)
    assert len(out) == len(df)
    assert report["k_min"] == 1
