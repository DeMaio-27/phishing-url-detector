import pandas as pd
import pytest

from src.errors import add_segments, is_free_platform, segment_report, worst_errors


@pytest.fixture
def oof():
    return pd.DataFrame({
        "hostname": ["google.com", "cdn.example.com", "paypal-login.web.app", "scam.xyz"],
        "label": [0, 0, 1, 1],
        "fold": [1, 2, 3, 4],
        "phishing_probability": [0.1, 0.8, 0.9, 0.2],
    })


def test_is_free_platform_uses_private_suffixes():
    assert is_free_platform("paypal-login.web.app")
    assert not is_free_platform("google.com")


def test_add_segments_marks_subdomain_and_platform(oof):
    df = add_segments(oof)
    assert list(df["sottodominio"]) == [False, True, False, False]
    assert list(df["piattaforma_gratuita"]) == [False, False, True, False]


def test_segment_report_computes_fp_rate_and_recall(oof):
    report = segment_report(add_segments(oof), "sottodominio")
    # senza sottodominio: google.com (legittimo, ok), web.app (preso), scam.xyz (perso)
    assert report.loc[False, "righe"] == 3
    assert report.loc[False, "FP rate"] == 0.0
    assert report.loc[False, "recall"] == 0.5
    assert report.loc[True, "FP rate"] == 1.0


def test_worst_errors_orders_by_confidence(oof):
    fp, fn = worst_errors(oof, n=1)
    assert list(fp["hostname"]) == ["cdn.example.com"]
    assert list(fn["hostname"]) == ["scam.xyz"]
