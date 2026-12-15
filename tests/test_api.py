import pytest
from fastapi.testclient import TestClient

from src.api import app


@pytest.fixture
def client(tiny_bundle):
    app.state.model = tiny_bundle
    with TestClient(app) as test_client:
        yield test_client
    del app.state.model


@pytest.fixture
def client_without_model():
    app.state.model = None
    with TestClient(app) as test_client:
        yield test_client
    del app.state.model


def test_index_page(client):
    response = client.get("/")

    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "Phishing URL Detector" in response.text


def test_health(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json() == {"status": "ok", "model_loaded": True}


def test_predict_ok(client):
    response = client.post("/predict", json={"url": "https://paypal-login-verify.web.app/x"})

    assert response.status_code == 200
    body = response.json()
    assert body["hostname"] == "paypal-login-verify.web.app"
    assert 0.0 <= body["phishing_probability"] <= 1.0


def test_predict_invalid_url(client):
    response = client.post("/predict", json={"url": "http://[invalid"})

    assert response.status_code == 422


def test_predict_empty_url(client):
    response = client.post("/predict", json={"url": ""})

    assert response.status_code == 422


def test_predict_without_model(client_without_model):
    response = client_without_model.post("/predict", json={"url": "https://example.com"})

    assert response.status_code == 503
