# Phishing URL Detector

A machine-learning classifier that flags phishing hostnames, to be exposed through a REST API.

> Status: in development (defensive study project, using public data only).

## Objective
Given a URL, estimate the probability that it is a phishing site.

In the current version (v0.1) the model looks **only at the hostname** (e.g. `login.example.com`), not at the full URL, and uses 7 lexical features: length, number of dots, hyphens and digits, whether it is an IP address, character entropy and the presence of suspicious keywords (`login`, `secure`, `verify`, `account`, `update`, `bank`). TLD and base-domain features are planned for v0.2.

## Status

**v0.1** – dataset, exploratory analysis, feature extraction and baseline model.

## Dataset

31,386 hostnames, balanced: 15,693 phishing (PhishTank, downloaded 2026-12-11) and 15,693 legitimate (random sample of the Tranco top 1M). Only the hostname is classified, not the full URL. See `data/README.md` for download instructions.

## Key findings from the EDA

- 78% of phishing hostnames have two dots, while 90% of legitimate ones have one. This is mostly a **source bias**: Tranco lists registered domains, PhishTank lists full hostnames with subdomains.
- 48% of phishing hostnames sit on 15 free hosting platforms (`web.app`, `firebaseapp.com`, `r2.dev`, `weebly.com`, …).
- Many hostnames belong to the same campaign, so train and test are split **by base domain** to avoid leakage.

## Baseline results (v0.1)

Logistic regression on 7 hostname features, `StratifiedGroupKFold` split by base domain, 6,278 test hostnames.

| Model | Precision (phishing) | Recall (phishing) | F1 (phishing) |
|---|---|---|---|
| Rule: 2+ dots = phishing | – | – | 0.857 |
| Logistic regression | 0.90 | 0.84 | 0.870 |

The model barely beats the one-line rule: it mostly learns the dot count. False positive rate on legitimate sites is 9.6%. Reducing it is the goal of v0.2.

## Limitations

- Hostname only: no path, page content or domain age.
- Source bias between PhishTank and Tranco (subdomains, free hosting platforms).
- Base domain uses the last two labels, so suffixes like `co.uk` are handled incorrectly.
- Keyword features (e.g. `bank`) also match legitimate sites.
- Results come from a single train/test fold, not yet averaged across folds.

## Roadmap
- [x] v0.1 – data, feature extraction, baseline
- [ ] v0.2 – model comparison and evaluation
- [ ] v0.3 – FastAPI, web interface, Docker
- [ ] v1.0 – documentation, results, and limitations

## Structure
```text
src/        source code (data loading, feature extraction, training)
tests/      automated tests
notebooks/  data exploration
data/       data (not versioned; see data/README.md)
models/     trained models (not versioned)
docs/       documentation and charts
```

## Setup
Developed with Python 3.14.

```bash
python -m venv .venv

# Linux / macOS
source .venv/bin/activate
# Windows (Git Bash)
source .venv/Scripts/activate
# Windows (PowerShell / cmd)
.venv\Scripts\activate

pip install -r requirements.txt
```

## Usage
Run every command from the project root, after downloading the raw data into `data/raw/` (see `data/README.md`).

```bash
python -m src.data    # build data/processed/dataset.csv
python -m src.train   # train the baseline and print the evaluation
pytest                # run the tests
```

The exploratory analysis is in `notebooks/01_eda.ipynb`.

## License
MIT; see `LICENSE`.
