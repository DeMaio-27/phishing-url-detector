import pytest

from src.predict import predict_url


def test_predict_url_returns_expected_fields(tiny_bundle):
    result = predict_url("https://www.Google.com/search?q=x", tiny_bundle)

    assert result["hostname"] == "google.com"
    assert 0.0 <= result["phishing_probability"] <= 1.0
    assert isinstance(result["is_phishing"], bool)


def test_predict_url_uses_hostname_only(tiny_bundle):
    a = predict_url("https://example.com/", tiny_bundle)
    b = predict_url("https://example.com/login/verify?account=1", tiny_bundle)

    assert a["phishing_probability"] == b["phishing_probability"]


def test_predict_url_rejects_invalid_url(tiny_bundle):
    with pytest.raises(ValueError):
        predict_url("http://[invalid", tiny_bundle)
