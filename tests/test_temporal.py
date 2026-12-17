import pandas as pd

from src.temporal import detection_rate, new_hostnames, phishing_report, score, submitted_after


def test_new_hostnames_excludes_training_and_duplicates():
    new = new_hostnames(["a.com", "b.com", "b.com", "c.com"], ["a.com"])
    assert list(new) == ["b.com", "c.com"]


def test_submitted_after_keeps_only_later_rows():
    df = pd.DataFrame({
        "submission_time": ["2026-12-10T23:00:00+00:00", "2026-12-12T08:00:00+00:00", "rotto"],
        "url": ["a", "b", "c"],
    })
    assert list(submitted_after(df, "2026-12-11")["url"]) == ["b"]


def test_detection_rate_uses_threshold():
    assert detection_rate([0.2, 0.5, 0.9]) == 2 / 3
    assert pd.isna(detection_rate([]))


def test_phishing_report_splits_known_base_domains():
    hostnames = ["login.evil.com", "fresh-scam.net"]
    report = phishing_report(hostnames, [0.9, 0.1], training_hostnames=["evil.com"])

    assert report.loc["Tutti", "righe"] == 2
    assert report.loc["Dominio base gia' visto in training", "recall"] == 1.0
    assert report.loc["Dominio base mai visto", "recall"] == 0.0
    assert report.loc["Con sottodominio", "righe"] == 1


def test_score_returns_one_probability_per_hostname(tiny_bundle):
    p = score(["google.com", "paypal-login-verify.web.app"], tiny_bundle)
    assert len(p) == 2
    assert all(0 <= x <= 1 for x in p)
