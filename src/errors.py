"""Analisi degli errori del modello finale.

    python -m src.train    # crea data/processed/oof_predictions.csv
    python -m src.errors

Usa le previsioni out-of-fold: ogni hostname e' giudicato da un modello che
non l'ha visto in training. Mostra in quali gruppi il modello sbaglia di piu'
e gli errori piu' sicuri (quelli che fanno piu' danno).
"""
from pathlib import Path

import pandas as pd

from src.features import _TLD_EXTRACTOR, base_domain, extract_features

BASE_DIR = Path(__file__).resolve().parent.parent
OOF_PATH = BASE_DIR / "data" / "processed" / "oof_predictions.csv"
THRESHOLD = 0.5
TOP_N = 10


def is_free_platform(hostname):
    """Suffisso privato della Public Suffix List: web.app, firebaseapp.com, ..."""
    return bool(_TLD_EXTRACTOR(hostname).is_private)


def add_segments(df):
    features = pd.DataFrame(df["hostname"].apply(extract_features).tolist(), index=df.index)
    return df.assign(
        sottodominio=df["hostname"] != df["hostname"].apply(base_domain),
        piattaforma_gratuita=df["hostname"].apply(is_free_platform),
        marchio=features["has_brand_word"] == 1,
        parola_sospetta=features["has_suspicious_word"] == 1,
        lunghezza=pd.cut(
            features["hostname_length"],
            bins=[0, 10, 20, 30, 1000],
            labels=["1-10", "11-20", "21-30", "31+"],
        ),
    )


def segment_report(df, column, threshold=THRESHOLD):
    """Per ogni valore del segmento: righe, quota phishing, FP rate, recall."""
    pred = df["phishing_probability"] >= threshold
    rows = []

    for value, part in df.groupby(column, observed=True):
        p = pred[part.index]
        legit, phish = part["label"] == 0, part["label"] == 1
        rows.append({
            column: value,
            "righe": len(part),
            "% phishing": phish.mean(),
            "FP rate": p[legit].mean() if legit.any() else float("nan"),
            "recall": p[phish].mean() if phish.any() else float("nan"),
        })

    return pd.DataFrame(rows).set_index(column)


def worst_errors(df, n=TOP_N):
    """Falsi positivi con probabilita' piu' alta e falsi negativi con la piu' bassa."""
    fp = df[df["label"] == 0].nlargest(n, "phishing_probability")
    fn = df[df["label"] == 1].nsmallest(n, "phishing_probability")
    return fp, fn


def main():
    if not OOF_PATH.exists():
        raise SystemExit("Manca oof_predictions.csv: lancia prima python -m src.train")

    df = add_segments(pd.read_csv(OOF_PATH))
    fmt = {"% phishing": "{:.1%}".format, "FP rate": "{:.1%}".format, "recall": "{:.1%}".format}

    for column in ["sottodominio", "piattaforma_gratuita", "marchio", "parola_sospetta", "lunghezza"]:
        print(segment_report(df, column).to_string(formatters=fmt), end="\n\n")

    fp, fn = worst_errors(df)
    cols = ["hostname", "phishing_probability"]
    print(f"Falsi positivi piu' sicuri (legittimi giudicati phishing):\n{fp[cols].to_string(index=False)}\n")
    print(f"Falsi negativi piu' sicuri (phishing giudicati legittimi):\n{fn[cols].to_string(index=False)}")


if __name__ == "__main__":
    main()
