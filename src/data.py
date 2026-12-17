from pathlib import Path
from urllib.parse import urlparse

import pandas as pd

from src.features import base_domain


BASE_DIR = Path(__file__).resolve().parent.parent
PHISHING_PATH = BASE_DIR / "data" / "raw" / "phishtank.csv"
LEGIT_PATH = BASE_DIR / "data" / "raw" / "tranco.csv"
UMBRELLA_PATH = BASE_DIR / "data" / "raw" / "umbrella.csv"
OUTPUT_PATH = BASE_DIR / "data" / "processed" / "dataset.csv"
RANDOM_STATE = 42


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


def has_subdomain(hostname):
    return hostname != base_domain(hostname)


def count_dots(hostname):
    return hostname.count(".")


def load_phishing(path):
    return phishing_hostnames(pd.read_csv(path))


def phishing_hostnames(df):
    """Hostname unici dei phishing verificati di un export PhishTank."""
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

    df = df.sample(n=min(n, len(df)), random_state=RANDOM_STATE)

    df["hostname"] = df["domain"].apply(extract_hostname)

    df = df.dropna(subset=["hostname"])
    df = df.drop_duplicates(subset=["hostname"])

    return df["hostname"].reset_index(drop=True)


def load_umbrella_subdomains(path, trusted_domains):
    """Hostname legittimi con sottodominio, presi da Cisco Umbrella.

    Teniamo solo quelli il cui dominio base e' anche in Tranco: Umbrella
    misura le query DNS, quindi contiene anche domini malevoli.
    """
    df = pd.read_csv(
        path,
        header=None,
        names=["rank", "domain"]
    )

    df["hostname"] = df["domain"].apply(extract_hostname)
    df = df.dropna(subset=["hostname"])
    df = df[~df["hostname"].str.endswith(".arpa")]
    df = df.drop_duplicates(subset=["hostname"])

    df = df[df["hostname"].apply(has_subdomain)]
    df = df[df["hostname"].apply(base_domain).isin(trusted_domains)]

    return df["hostname"].reset_index(drop=True)


def sample_like(candidates, reference, n):
    """Campiona n hostname con la stessa distribuzione di punti di reference.

    Senza questo passo i legittimi di Umbrella (spesso hostname tecnici con
    molti punti) insegnerebbero al modello "tanti punti = legittimo".
    """
    candidates = pd.Series(candidates)
    target_share = pd.Series(reference).apply(count_dots).value_counts(normalize=True)
    candidate_dots = candidates.apply(count_dots)

    parts = []

    for dots, share in target_share.items():
        pool = candidates[candidate_dots == dots]
        k = min(round(share * n), len(pool))
        parts.append(pool.sample(n=k, random_state=RANDOM_STATE))

    return pd.concat(parts, ignore_index=True)


def build_dataset():
    phishing = load_phishing(PHISHING_PATH)

    # I phishing con sottodominio guidano quanti legittimi con sottodominio servono:
    # cosi' "ha un sottodominio" non distingue piu' le due classi.
    phishing_with_sub = phishing[phishing.apply(has_subdomain)]
    n_with_sub = len(phishing_with_sub)
    n_without_sub = len(phishing) - n_with_sub

    tranco_domains = set(
        pd.read_csv(LEGIT_PATH, header=None, names=["rank", "domain"])["domain"]
        .str.strip()
        .str.lower()
    )

    legit_plain = load_legit(LEGIT_PATH, n_without_sub)
    legit_sub = sample_like(
        load_umbrella_subdomains(UMBRELLA_PATH, tranco_domains),
        phishing_with_sub,
        n_with_sub,
    )

    phishing_df = pd.DataFrame({
        "hostname": phishing,
        "label": 1
    })

    legit_df = pd.DataFrame({
        "hostname": pd.concat([legit_plain, legit_sub], ignore_index=True),
        "label": 0
    }).drop_duplicates(subset=["hostname"])

    common = set(phishing_df["hostname"]) & set(legit_df["hostname"])

    phishing_df = phishing_df[~phishing_df["hostname"].isin(common)]
    legit_df = legit_df[~legit_df["hostname"].isin(common)]

    # Unisce e mescola i dataset
    dataset = pd.concat(
        [phishing_df, legit_df],
        ignore_index=True
    )

    dataset = dataset.sample(frac=1, random_state=RANDOM_STATE).reset_index(drop=True)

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
    print("\nQuota con sottodominio per classe:")
    print(dataset.groupby("label")["hostname"].apply(
        lambda h: h.apply(has_subdomain).mean()
    ).rename({0: "Legittimi", 1: "Phishing"}).round(3))
