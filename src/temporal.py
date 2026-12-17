"""Test temporale: il modello v1.1 riconosce phishing segnalati DOPO il training?

    python -m src.temporal --download   # scarica PhishTank di oggi e valuta
    python -m src.temporal              # rivaluta un file gia' scaricato
    python -m src.temporal --after 2026-12-11   # solo phishing segnalati dopo il dataset

La cross-validation mescola phishing dello stesso periodo. Qui il modello resta
quello salvato (models/model.joblib) e lo valutiamo su hostname phishing nuovi:
mai presenti in dataset.csv. E' la domanda vera: "funziona domani?".

Se in data/raw/ ci sono tranco.csv e umbrella.csv, misura anche i falsi positivi
su legittimi mai visti, campionati con la stessa quota di sottodomini.
"""
import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

import pandas as pd

from src.data import (
    LEGIT_PATH,
    UMBRELLA_PATH,
    extract_hostname,
    has_subdomain,
    load_umbrella_subdomains,
    phishing_hostnames,
    sample_like,
)
from src.download import PHISHTANK_URL, fetch, sha256
from src.features import base_domain, extract_features
from src.predict import THRESHOLD, load_model

BASE_DIR = Path(__file__).resolve().parent.parent
DATASET_PATH = BASE_DIR / "data" / "processed" / "dataset.csv"
FRESH_PATH = BASE_DIR / "data" / "raw" / "phishtank_fresh.csv"
FRESH_MANIFEST = BASE_DIR / "data" / "raw" / "phishtank_fresh.json"
RANDOM_STATE = 42


def download_fresh(path=FRESH_PATH, manifest_path=FRESH_MANIFEST):
    data = fetch(PHISHTANK_URL)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    manifest = {
        "downloaded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "url": PHISHTANK_URL,
        "bytes": len(data),
        "sha256": sha256(data),
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
    print(f"Scaricato {path.relative_to(BASE_DIR)} ({len(data):,} byte)")


def new_hostnames(candidates, training_hostnames):
    """Solo hostname mai visti in training (ne' come phishing ne' come legittimi)."""
    seen = set(training_hostnames)
    candidates = pd.Series(candidates).drop_duplicates()
    return candidates[~candidates.isin(seen)].reset_index(drop=True)


def submitted_after(df, date):
    """Righe PhishTank con submission_time successiva a date (UTC)."""
    times = pd.to_datetime(df["submission_time"], utc=True, errors="coerce")
    return df[times > pd.Timestamp(date, tz="UTC")]


def score(hostnames, bundle):
    X = pd.DataFrame([extract_features(h) for h in hostnames])[bundle["feature_names"]]
    return bundle["model"].predict_proba(X)[:, 1]


def detection_rate(probabilities, threshold=THRESHOLD):
    probabilities = pd.Series(probabilities)
    return float((probabilities >= threshold).mean()) if len(probabilities) else float("nan")


def phishing_report(hostnames, probabilities, training_hostnames):
    """Recall per sottogruppo: il dominio base era gia' noto? c'e' un sottodominio?"""
    known_bases = {base_domain(h) for h in training_hostnames}
    df = pd.DataFrame({"hostname": hostnames, "p": probabilities})
    df["base_known"] = df["hostname"].apply(base_domain).isin(known_bases)
    df["subdomain"] = df["hostname"].apply(has_subdomain)

    groups = {
        "Tutti": df,
        "Dominio base gia' visto in training": df[df["base_known"]],
        "Dominio base mai visto": df[~df["base_known"]],
        "Con sottodominio": df[df["subdomain"]],
        "Senza sottodominio": df[~df["subdomain"]],
    }
    return pd.DataFrame(
        {"righe": len(g), "recall": detection_rate(g["p"])} for g in groups.values()
    ).set_axis(list(groups), axis=0)


def unseen_legit(training_hostnames, reference_phishing, n):
    """Legittimi mai visti, con la stessa quota di sottodomini dei phishing nuovi."""
    with_sub = reference_phishing[reference_phishing.apply(has_subdomain)]
    n_sub = round(n * len(with_sub) / len(reference_phishing))

    tranco = pd.read_csv(LEGIT_PATH, header=None, names=["rank", "domain"])
    tranco_domains = set(tranco["domain"].str.strip().str.lower())

    plain = new_hostnames(tranco["domain"].apply(extract_hostname).dropna(), training_hostnames)
    plain = plain[~plain.apply(has_subdomain)]
    plain = plain.sample(n=min(n - n_sub, len(plain)), random_state=RANDOM_STATE)

    subs = new_hostnames(load_umbrella_subdomains(UMBRELLA_PATH, tranco_domains), training_hostnames)
    subs = sample_like(subs, with_sub, n_sub)

    return pd.concat([plain, subs], ignore_index=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--download", action="store_true", help="scarica prima PhishTank di oggi")
    parser.add_argument("--after", help="tieni solo i phishing segnalati dopo questa data (es. 2026-12-11)")
    args = parser.parse_args()

    if args.download:
        download_fresh()

    if not FRESH_PATH.exists():
        raise SystemExit(f"Manca {FRESH_PATH.relative_to(BASE_DIR)}: lancia con --download")

    training = pd.read_csv(DATASET_PATH)["hostname"]
    bundle = load_model()

    raw = pd.read_csv(FRESH_PATH)
    if args.after:
        raw = submitted_after(raw, args.after)
    fresh = phishing_hostnames(raw)
    new = new_hostnames(fresh, training)
    if FRESH_MANIFEST.exists():
        print(f"PhishTank scaricato il {json.loads(FRESH_MANIFEST.read_text())['downloaded_at']}")
    print(f"Phishing verificati nel file: {len(fresh)}  di cui nuovi: {len(new)}\n")

    if new.empty:
        raise SystemExit("Nessun phishing nuovo da valutare.")

    p_phish = score(new, bundle)
    report = phishing_report(new, p_phish, training)
    print(f"Phishing nuovi riconosciuti (soglia {THRESHOLD}):")
    print(report.to_string(formatters={"recall": "{:.1%}".format}))

    if not (LEGIT_PATH.exists() and UMBRELLA_PATH.exists()):
        print("\ntranco.csv/umbrella.csv assenti in data/raw: salto i falsi positivi.")
        return

    legit = unseen_legit(training, new, len(new))
    p_legit = score(legit, bundle)
    fp_rate = detection_rate(p_legit)
    tp, fp = (p_phish >= THRESHOLD).sum(), (p_legit >= THRESHOLD).sum()
    recall = report.loc["Tutti", "recall"]
    precision = tp / (tp + fp) if tp + fp else float("nan")
    f1 = 2 * precision * recall / (precision + recall)

    print(f"\nLegittimi mai visti: {len(legit)}  falsi positivi: {fp_rate:.1%}")
    print(f"Set bilanciato nuovo: precision {precision:.3f}  recall {recall:.3f}  F1 {f1:.3f}")


if __name__ == "__main__":
    main()
