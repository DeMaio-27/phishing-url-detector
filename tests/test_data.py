import pandas as pd
import pytest

from src.data import extract_hostname, has_subdomain, sample_like


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("https://www.Example.com/login?x=1", "example.com"),
        ("http://sub.example.co.uk:8080/path", "sub.example.co.uk"),
        ("example.com", "example.com"),
        ("http://192.168.1.1/admin", "192.168.1.1"),
        ("", None),
        (None, None),
        ("http://[invalid", None),
    ],
)
def test_extract_hostname(value, expected):
    assert extract_hostname(value) == expected


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("mail.google.com", True),
        ("google.com", False),
        ("bbc.co.uk", False),
        ("evil.web.app", False),
        ("login.evil.web.app", True),
    ],
)
def test_has_subdomain(hostname, expected):
    assert has_subdomain(hostname) is expected


def test_sample_like_matches_dot_distribution():
    candidates = [f"a{i}.b.com" for i in range(50)] + [f"a{i}.b.c.com" for i in range(50)]
    reference = ["x.y.com"] * 3 + ["x.y.z.com"]

    sample = sample_like(candidates, reference, 20)

    dots = pd.Series(sample).str.count(r"\.").value_counts()
    assert len(sample) == 20
    assert dots[2] == 15
    assert dots[3] == 5
