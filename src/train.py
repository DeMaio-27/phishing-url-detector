from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import confusion_matrix, f1_score
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src.features import base_domain, extract_features

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = BASE_DIR / "data" / "processed" / "dataset.csv"
MODEL_PATH = BASE_DIR / "models" / "model.joblib"
FINAL_MODEL = "Random forest"
RANDOM_STATE = 42
N_SPLITS = 5


class DotsRule:
    """Baseline senza apprendimento: phishing se l'hostname ha 2 o piu' punti."""

    def fit(self, X, y):
        return self

    def predict(self, X):
        return (X["dots"] >= 2).astype(int).to_numpy()


def build_models():
    return {
        "Regola dots >= 2": DotsRule(),
        "Regressione logistica": Pipeline([
            ("scaler", StandardScaler()),
            ("classifier", LogisticRegression(
                max_iter=1000,
                random_state=RANDOM_STATE
            )),
        ]),
        "Random forest": RandomForestClassifier(
            n_estimators=300,
            min_samples_leaf=5,
            n_jobs=-1,
            random_state=RANDOM_STATE
        ),
        "Gradient boosting": HistGradientBoostingClassifier(
            random_state=RANDOM_STATE
        ),
    }


def false_positive_rate(y_true, y_pred):
    tn, fp, _, _ = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    return fp / (tn + fp)


def main():
    df = pd.read_csv(DATA_PATH)

    X = pd.DataFrame(df["hostname"].apply(extract_features).tolist())
    y = df["label"].to_numpy()
    groups = df["hostname"].apply(base_domain)

    # I legittimi (Tranco) non hanno mai sottodomini: su questo sottoinsieme
    # il conteggio dei punti non basta e si vede il segnale "vero".
    no_subdomain = (df["hostname"] == groups).to_numpy()

    splitter = StratifiedGroupKFold(
        n_splits=N_SPLITS,
        shuffle=True,
        random_state=RANDOM_STATE
    )
    folds = list(splitter.split(X, y, groups))

    for train_idx, test_idx in folds:
        shared = set(groups.iloc[train_idx]) & set(groups.iloc[test_idx])
        assert not shared, "Lo stesso dominio base e' sia in train che in test"

    print(f"Righe: {len(df)}  Gruppi: {groups.nunique()}  Fold: {N_SPLITS}")
    print(f"Righe senza sottodominio: {no_subdomain.sum()}\n")
    print(f"{'Modello':<24}{'F1 phishing':>18}{'FP legittimi':>16}{'F1 senza sottodom.':>22}")

    for name, model in build_models().items():
        f1_scores, fp_rates, f1_no_sub = [], [], []

        for train_idx, test_idx in folds:
            model.fit(X.iloc[train_idx], y[train_idx])
            y_pred = model.predict(X.iloc[test_idx])
            y_test = y[test_idx]
            subset = no_subdomain[test_idx]

            f1_scores.append(f1_score(y_test, y_pred, zero_division=0))
            fp_rates.append(false_positive_rate(y_test, y_pred))
            f1_no_sub.append(f1_score(y_test[subset], y_pred[subset], zero_division=0))

        print(
            f"{name:<24}"
            f"{np.mean(f1_scores):>10.4f} ± {np.std(f1_scores):.4f}"
            f"{np.mean(fp_rates):>16.1%}"
            f"{np.mean(f1_no_sub):>14.4f} ± {np.std(f1_no_sub):.4f}"
        )

    # Il modello finale si allena su tutti i dati: la cross-validation sopra
    # serve solo a stimare quanto funziona su domini mai visti.
    final_model = build_models()[FINAL_MODEL]
    final_model.fit(X, y)

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": final_model,
            "feature_names": list(X.columns),
            "model_name": FINAL_MODEL,
        },
        MODEL_PATH,
        compress=3,
    )
    print(f"\nModello finale ({FINAL_MODEL}) salvato in {MODEL_PATH}")


if __name__ == "__main__":
    main()
