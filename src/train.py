from pathlib import Path

import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    f1_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src.features import extract_features

DATA_PATH = Path("data/processed/dataset.csv")
RANDOM_STATE = 42


def base_domain(hostname):
    labels = hostname.strip().lower().split(".")
    return ".".join(labels[-2:]) if len(labels) >= 2 else hostname.strip().lower()


def main():
    df = pd.read_csv(DATA_PATH)

    X = pd.DataFrame(df["hostname"].apply(extract_features).tolist())
    y = df["label"]
    groups = df["hostname"].apply(base_domain)

    splitter = StratifiedGroupKFold(
        n_splits=5,
        shuffle=True,
        random_state=RANDOM_STATE
    )

    train_idx, test_idx = next(splitter.split(X, y, groups))

    X_train = X.iloc[train_idx]
    X_test = X.iloc[test_idx]
    y_train = y.iloc[train_idx]
    y_test = y.iloc[test_idx]
    groups_train = groups.iloc[train_idx]
    groups_test = groups.iloc[test_idx]

    print(f"Righe train: {len(X_train)}")
    print(f"Righe test: {len(X_test)}")
    print(f"Quota phishing train: {y_train.mean():.2%}")
    print(f"Quota phishing test: {y_test.mean():.2%}")

    shared_groups = set(groups_train) & set(groups_test)

    print(f"Gruppi condivisi tra train e test: {len(shared_groups)}")
    print(f"Intersezione vuota: {len(shared_groups) == 0}")

    model = Pipeline([
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(
            max_iter=1000,
            random_state=RANDOM_STATE
        )),
    ])

    model.fit(X_train, y_train)
    y_pred = model.predict(X_test)

    print("\nReport di classificazione:")
    print(classification_report(
        y_test,
        y_pred,
        target_names=["legittimo", "phishing"]
    ))

    print("Matrice di confusione:")
    print(confusion_matrix(y_test, y_pred))

    baseline_pred = (X_test["dots"] >= 2).astype(int)
    baseline_f1 = f1_score(y_test, baseline_pred, zero_division=0)

    model_f1 = f1_score(y_test, y_pred, zero_division=0)

    print("\nConfronto F1-score (classe phishing):")
    print(f"Regressione logistica: {model_f1:.4f}")
    print(f"Baseline dots >= 2:    {baseline_f1:.4f}")


if __name__ == "__main__":
    main()
