import pandas as pd
import pytest
from sklearn.ensemble import RandomForestClassifier

from src.features import extract_features


@pytest.fixture(scope="session")
def tiny_bundle():
    """Modello minuscolo allenato al volo: i test non dipendono da models/."""
    hostnames = [
        "google.com", "wikipedia.org", "mail.google.com", "github.com",
        "paypal-login-verify.web.app", "secure-account-update123.firebaseapp.com",
        "apple-id-verify.r2.dev", "login-microsoft365-secure.weebly.com",
    ]
    labels = [0, 0, 0, 0, 1, 1, 1, 1]

    X = pd.DataFrame([extract_features(h) for h in hostnames])
    model = RandomForestClassifier(n_estimators=10, random_state=42).fit(X, labels)

    return {"model": model, "feature_names": list(X.columns), "model_name": "test"}
