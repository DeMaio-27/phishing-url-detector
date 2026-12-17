from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src.features import base_domain, extract_features

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = BASE_DIR / "data" / "processed" / "dataset.csv"
MODEL_PATH = BASE_DIR / "models" / "model.joblib"
OOF_PATH = BASE_DIR / "data" / "processed" / "oof_predictions.csv"
THRESHOLD = 0.5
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


def phishing_scores(model, X):
    """Punteggio continuo per PR-AUC e ROC-AUC (per la regola: il numero di punti)."""
    if hasattr(model, "predict_proba"):
        return model.predict_proba(X)[:, 1]
    return X["dots"].to_numpy()


def fold_metrics(y_true, y_pred, scores):
    return {
        "precision": precision_score(y_true, y_pred, zero_division=0),
        "recall": recall_score(y_true, y_pred, zero_division=0),
        "f1": f1_score(y_true, y_pred, zero_division=0),
        "pr_auc": average_precision_score(y_true, scores),
        "roc_auc": roc_auc_score(y_true, scores),
        "fp_rate": false_positive_rate(y_true, y_pred),
    }


def main():
    df = pd.read_csv(DATA_PATH)

    X = pd.DataFrame(df["hostname"].apply(extract_features).tolist())
    y = df["label"].to_numpy()
    groups = df["hostname"].apply(base_domain)

    # Hostname senza sottodominio: qui il conteggio dei punti non aiuta.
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
    print(
        f"{'Modello':<24}{'Precision':>10}{'Recall':>8}{'F1':>16}"
        f"{'PR-AUC':>8}{'ROC-AUC':>9}{'FP':>7}{'F1 no sub':>11}"
    )

    for name, model in build_models().items():
        rows, f1_no_sub = [], []
        oof_proba = np.zeros(len(df))
        oof_fold = np.zeros(len(df), dtype=int)

        for fold, (train_idx, test_idx) in enumerate(folds, start=1):
            model.fit(X.iloc[train_idx], y[train_idx])
            X_test, y_test = X.iloc[test_idx], y[test_idx]
            y_pred = model.predict(X_test)
            scores = phishing_scores(model, X_test)
            subset = no_subdomain[test_idx]

            rows.append(fold_metrics(y_test, y_pred, scores))
            f1_no_sub.append(f1_score(y_test[subset], y_pred[subset], zero_division=0))
            oof_proba[test_idx] = scores
            oof_fold[test_idx] = fold

        m = pd.DataFrame(rows)
        print(
            f"{name:<24}"
            f"{m['precision'].mean():>10.3f}{m['recall'].mean():>8.3f}"
            f"{m['f1'].mean():>9.3f} ± {m['f1'].std(ddof=0):.3f}"
            f"{m['pr_auc'].mean():>8.3f}{m['roc_auc'].mean():>9.3f}"
            f"{m['fp_rate'].mean():>7.1%}{np.mean(f1_no_sub):>11.3f}"
        )

        if name == FINAL_MODEL:
            final_oof = pd.DataFrame({
                "hostname": df["hostname"],
                "label": y,
                "fold": oof_fold,
                "phishing_probability": oof_proba,
            })

    # Previsioni out-of-fold del modello finale: ogni riga e' predetta da un
    # modello che non l'ha vista. Servono per l'analisi degli errori (src.errors).
    final_oof.to_csv(OOF_PATH, index=False)
    y_oof = (final_oof["phishing_probability"] >= THRESHOLD).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, y_oof, labels=[0, 1]).ravel()
    print(f"\nConfusion matrix {FINAL_MODEL} (out-of-fold, soglia {THRESHOLD}):")
    print(f"{'':<18}{'pred. legittimo':>16}{'pred. phishing':>16}")
    print(f"{'vero legittimo':<18}{tn:>16}{fp:>16}")
    print(f"{'vero phishing':<18}{fn:>16}{tp:>16}")
    print(f"Previsioni out-of-fold salvate in {OOF_PATH.relative_to(BASE_DIR)}")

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
