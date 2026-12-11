from pathlib import Path
from urllib.parse import urlparse

import pandas as pd


BASE_DIR = Path(__file__).resolve().parent.parent
PHISHING_PATH = BASE_DIR / "data" / "raw" / "phishtank.csv"
LEGIT_PATH = BASE_DIR / "data" / "raw" / "tranco.csv"
OUTPUT_PATH = BASE_DIR / "data" / "processed" / "dataset.csv"


def extract_hostname(value):
    if pd.isna(value):
        return None

    value = str(value).strip().lower()

    if not value:
        return None

    if "://" not in value:
        value = "//" + value

    try:
        hostname = urlparse(value).hostname
    except ValueError:
        # URL malformato (es. IPv6 non valido): lo scartiamo
        return None

    if not hostname:
        return None

    if hostname.startswith("www."):
        hostname = hostname[4:]

    return hostname if hostname else None


def load_phishing(path):
    df = pd.read_csv(path)

    if "verified" not in df.columns or "url" not in df.columns:
        raise ValueError("Il CSV phishing deve contenere le colonne 'verified' e 'url'.")

    df = df[df["verified"].astype(str).str.strip().str.lower() == "yes"].copy()

    df["hostname"] = df["url"].apply(extract_hostname)

    df = df.dropna(subset=["hostname"])
    df = df.drop_duplicates(subset=["hostname"])

    return df["hostname"].reset_index(drop=True)


def load_legit(path, n):
    df = pd.read_csv(
        path,
        header=None,
        names=["rank", "domain"]
    )

    df = df.sample(n=min(n, len(df)), random_state=42)

    df["hostname"] = df["domain"].apply(extract_hostname)

    df = df.dropna(subset=["hostname"])
    df = df.drop_duplicates(subset=["hostname"])

    return df["hostname"].reset_index(drop=True)


def build_dataset():
    phishing = load_phishing(PHISHING_PATH)
    legit = load_legit(LEGIT_PATH, len(phishing))

    phishing_df = pd.DataFrame({
        "hostname": phishing,
        "label": 1
    })

    legit_df = pd.DataFrame({
        "hostname": legit,
        "label": 0
    })

    common = set(phishing_df["hostname"]) & set(legit_df["hostname"])

    phishing_df = phishing_df[~phishing_df["hostname"].isin(common)]
    legit_df = legit_df[~legit_df["hostname"].isin(common)]

    # Unisce e mescola i dataset
    dataset = pd.concat(
        [phishing_df, legit_df],
        ignore_index=True
    )

    dataset = dataset.sample(frac=1, random_state=42).reset_index(drop=True)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    dataset.to_csv(OUTPUT_PATH, index=False)

    return dataset


if __name__ == "__main__":
    dataset = build_dataset()

    print("Dataset creato correttamente!")
    print(f"Percorso: {OUTPUT_PATH}")
    print(f"Totale righe: {len(dataset)}")
    print("\nDistribuzione delle classi:")
    print(dataset["label"].value_counts().sort_index().rename({
        0: "Legittimi",
        1: "Phishing"
    }))