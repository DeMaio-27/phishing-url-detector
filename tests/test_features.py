import pytest

from src.features import (
    base_domain,
    count_digits,
    count_dots,
    count_hyphens,
    digit_ratio,
    entropy,
    extract_features,
    has_suspicious_word,
    has_brand_word,
    hostname_length,
    is_ip,
    longest_label_length,
)


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("example.com", 11),
        ("", 0),
        ("WWW.Example.COM", 15),
    ],
)
def test_hostname_length(hostname, expected):
    assert hostname_length(hostname) == expected


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("example.com", 1),
        ("sub.example.co.uk", 3),
        ("localhost", 0),
        ("", 0),
    ],
)
def test_count_dots(hostname, expected):
    assert count_dots(hostname) == expected


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("secure-login.example.com", 1),
        ("example.com", 0),
        ("a-b-c.example", 2),
        ("", 0),
    ],
)
def test_count_hyphens(hostname, expected):
    assert count_hyphens(hostname) == expected


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("example123.com", 3),
        ("123.example", 3),
        ("example.com", 0),
        ("", 0),
    ],
)
def test_count_digits(hostname, expected):
    assert count_digits(hostname) == expected


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("192.168.1.1", True),
        ("2001:db8::1", True),
        ("example.com", False),
        ("256.1.1.1", False),
        ("", False),
    ],
)
def test_is_ip(hostname, expected):
    assert is_ip(hostname) is expected


def test_entropy_empty_string():
    assert entropy("") == 0.0


def test_entropy_single_repeated_character():
    assert entropy("aaaa") == 0.0


def test_entropy_uniform_two_characters():
    assert entropy("abab") == pytest.approx(1.0)


def test_entropy_all_unique_characters():
    assert entropy("abcd") == pytest.approx(2.0)


@pytest.mark.parametrize(
    "hostname",
    [
        "login.example.com",
        "secure.example.com",
        "verify.example.com",
        "account.example.com",
        "update.example.com",
        "bank.example.com",
    ],
)
def test_has_suspicious_word_detects_words(hostname):
    assert has_suspicious_word(hostname) == 1


@pytest.mark.parametrize(
    "hostname",
    [
        "example.com",
        "shop.example.org",
        "mywebsite.net",
        "",
    ],
)
def test_has_suspicious_word_returns_zero_when_absent(hostname):
    assert has_suspicious_word(hostname) == 0


def test_extract_features_returns_expected_keys_and_values():
    result = extract_features(" Secure-Login123.Example.com ")

    assert result == {
        "hostname_length": len("secure-login123.example.com"),
        "dots": 2,
        "hyphens": 1,
        "digits": 3,
        "is_ip": 0,
        "entropy": entropy("secure-login123.example.com"),
        "has_suspicious_word": 1,
        "digit_ratio": 3 / len("secure-login123.example.com"),
        "longest_label_length": len("secure-login123"),
        "has_brand_word": 0,
    }


def test_extract_features_normalizes_hostname():
    result = extract_features("  WWW.Example.COM  ")

    assert result["hostname_length"] == len("www.example.com")
    assert result["dots"] == 2
    assert result["has_suspicious_word"] == 0


def test_extract_features_identifies_ip():
    result = extract_features("192.168.1.1")

    assert result["is_ip"] == 1


def test_extract_features_returns_numeric_features():
    result = extract_features("example123.com")

    assert all(
        isinstance(value, (int, float))
        for value in result.values()
    )


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("login.paypal.com", "paypal.com"),
        ("www.bbc.co.uk", "bbc.co.uk"),
        ("evil.web.app", "evil.web.app"),
        ("192.168.1.1", "192.168.1.1"),
    ],
)
def test_base_domain(hostname, expected):
    assert base_domain(hostname) == expected


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("abc123.com", 0.3),
        ("example.com", 0.0),
        ("", 0.0),
    ],
)
def test_digit_ratio(hostname, expected):
    assert digit_ratio(hostname) == pytest.approx(expected)


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("login.verylonglabel.com", 13),
        ("a.b.c", 1),
        ("localhost", 9),
        ("", 0),
    ],
)
def test_longest_label_length(hostname, expected):
    assert longest_label_length(hostname) == expected


@pytest.mark.parametrize(
    ("hostname", "expected"),
    [
        ("paypal-secure.example.com", 1),
        ("support-netflix.web.app", 1),
        ("paypal.com", 0),
        ("www.paypal.com", 0),
        ("mail.google.com", 0),
        ("google.com.secure-login.top", 1),
        ("example.com", 0),
        ("", 0),
    ],
)
def test_has_brand_word(hostname, expected):
    assert has_brand_word(hostname) == expected
