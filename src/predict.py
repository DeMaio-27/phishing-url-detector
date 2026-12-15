from pathlib import Path

import joblib
import pandas as pd

from src.data import extract_hostname
from src.features import extract_features

BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE_DIR / "models" / "model.joblib"
THRESHOLD = 0.5


def load_model(path=MODEL_PATH):
    # joblib usa pickle: caricare solo modelli generati da noi con src.train
    return joblib.load(path)


def predict_url(url, bundle):
    """Stessa pipeline del training: URL -> hostname -> feature -> modello."""
    hostname = extract_hostname(url)

    if hostname is None:
        raise ValueError("URL non valido: impossibile estrarre l'hostname.")

    features = pd.DataFrame([extract_features(hostname)])[bundle["feature_names"]]
    probability = float(bundle["model"].predict_proba(features)[0, 1])

    return {
        "url": url,
        "hostname": hostname,
        "phishing_probability": round(probability, 4),
        "is_phishing": probability >= THRESHOLD,
    }
