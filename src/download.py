"""Scarica i dati del progetto.

    python -m src.download          # snapshot ufficiale: dataset.csv + model.joblib dalla release
    python -m src.download --raw    # fonti grezze di oggi (PhishTank, Tranco, Umbrella) in data/raw/

Lo snapshot riproduce esattamente i numeri del README. Le fonti grezze cambiano
ogni giorno: ricostruendo il dataset i risultati saranno simili ma non identici.
"""
import argparse
import hashlib
import io
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from urllib.request import Request, urlopen

BASE_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = BASE_DIR / "data" / "raw"
DATASET_PATH = BASE_DIR / "data" / "processed" / "dataset.csv"
MODEL_PATH = BASE_DIR / "models" / "model.joblib"

RELEASE_URL = "https://github.com/DeMaio-27/phishing-url-detector/releases/download/v1.1"
SNAPSHOT = {
    DATASET_PATH: ("dataset.csv", "4c9357f32466ccd6639aea4553c5627e241a42b4346ce22183e6a5c098b59422"),
    MODEL_PATH: ("model.joblib", "67df568a7c2f795a4e9fe4e545ac9a8959409364bd74fde8c359d71e078a7f12"),
}

PHISHTANK_URL = "http://data.phishtank.com/data/online-valid.csv"
TRANCO_URL = "https://tranco-list.eu/top-1m.csv.zip"
TRANCO_ID_URL = "https://tranco-list.eu/top-1m-id"
UMBRELLA_URL = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"

# PhishTank chiede un User-Agent descrittivo.
USER_AGENT = "phishing-url-detector/1.1 (study project)"
TIMEOUT = 120


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(url: str) -> bytes:
    request = Request(url, headers={"User-Agent": USER_AGENT})
    with urlopen(request, timeout=TIMEOUT) as response:
        return response.read()


def verify(data: bytes, expected: str, name: str) -> None:
    actual = sha256(data)
    if actual != expected:
        raise ValueError(f"Checksum errato per {name}: atteso {expected}, ottenuto {actual}")


def extract_single_csv(zip_bytes: bytes) -> bytes:
    """Gli zip di Tranco e Umbrella contengono un solo CSV (top-1m.csv)."""
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        names = [n for n in archive.namelist() if n.endswith(".csv")]
        if len(names) != 1:
            raise ValueError(f"Attesi 1 CSV nello zip, trovati: {names}")
        return archive.read(names[0])


def download_snapshot() -> None:
    for path, (asset, expected) in SNAPSHOT.items():
        print(f"Scarico {asset}...")
        data = fetch(f"{RELEASE_URL}/{asset}")
        verify(data, expected, asset)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        print(f"  ok -> {path.relative_to(BASE_DIR)}")


def download_raw() -> None:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")

    files = {
        "phishtank.csv": (PHISHTANK_URL, fetch(PHISHTANK_URL)),
        "tranco.csv": (TRANCO_URL, extract_single_csv(fetch(TRANCO_URL))),
        "umbrella.csv": (UMBRELLA_URL, extract_single_csv(fetch(UMBRELLA_URL))),
    }

    manifest = {
        "downloaded_at": now,
        "tranco_list_id": fetch(TRANCO_ID_URL).decode().strip(),
        "files": {},
    }

    for name, (url, data) in files.items():
        (RAW_DIR / name).write_bytes(data)
        manifest["files"][name] = {"url": url, "bytes": len(data), "sha256": sha256(data)}
        print(f"  ok -> data/raw/{name} ({len(data):,} byte)")

    (RAW_DIR / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("Manifest scritto in data/raw/manifest.json. Ora: python -m src.data")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--raw", action="store_true", help="scarica le fonti grezze di oggi invece dello snapshot")
    args = parser.parse_args()

    download_raw() if args.raw else download_snapshot()


if __name__ == "__main__":
    main()
