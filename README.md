# Phishing URL Detector

[![tests](https://github.com/DeMaio-27/phishing-url-detector/actions/workflows/tests.yml/badge.svg)](https://github.com/DeMaio-27/phishing-url-detector/actions/workflows/tests.yml)
[![release](https://img.shields.io/github/v/release/DeMaio-27/phishing-url-detector)](https://github.com/DeMaio-27/phishing-url-detector/releases)
![python](https://img.shields.io/badge/python-3.14-blue)
![docker](https://img.shields.io/badge/docker-ready-2496ED?logo=docker&logoColor=white)
[![license](https://img.shields.io/github/license/DeMaio-27/phishing-url-detector)](LICENSE)

A machine-learning classifier that flags phishing hostnames, served through a REST API, a web page and a Docker image.

![Web page: a phishing hostname flagged with its probability](docs/screenshot.png)

> Defensive study project, using public data only. Not a security product.

## Objective
Given a URL, estimate the probability that it is a phishing site.

The model looks **only at the hostname** (e.g. `login.example.com`), not at the full URL, and uses 10 lexical features: length, number of dots, hyphens and digits, digit ratio, length of the longest label, whether it is an IP address, character entropy, suspicious keywords (`login`, `verify`, `bank`, …) and imitated brand names (`paypal`, `microsoft`, …).

## Status

**v1.1** – debiased dataset, 5-fold model comparison, Random Forest served by FastAPI with a web page, Docker image, checksum-verified data snapshot. Temporal test and error analysis are on `main` and will ship in v1.2.

## Dataset

31,382 hostnames, balanced: 15,691 phishing and 15,691 legitimate. Only the hostname is classified, not the full URL. Get the exact snapshot with `python -m src.download`, or rebuild it from the raw sources: see `data/README.md`.

| Source | Class | Hostnames | Notes |
|---|---|---|---|
| PhishTank (2026-12-11) | phishing | 15,691 | verified, online |
| Tranco top 1M | legitimate | 9,785 | registered domains, no subdomain |
| Cisco Umbrella top 1M (2026-12-14) | legitimate | 5,906 | hostnames with a subdomain |

Both classes have exactly **37.6%** of hostnames with a subdomain. Umbrella hostnames are kept only if their base domain is also in Tranco (Umbrella is DNS-based and contains malicious domains), and are sampled with the same dot distribution as the phishing hostnames with a subdomain.

## Key findings

- **The v0.1 results measured the data sources, not phishing.** In the v0.1 dataset 0% of legitimate hostnames had a subdomain (Tranco lists registered domains) against 38% of phishing ones, so "has a subdomain" was almost a perfect label. Adding legitimate hostnames with subdomains dropped the best F1 from 0.886 to 0.758: that is the honest number.
- 48% of phishing hostnames sit on free hosting platforms (`web.app`, `firebaseapp.com`, `r2.dev`, `weebly.com`, …).
- Many hostnames belong to the same campaign, so train and test are split **by base domain**, computed with the Public Suffix List (`tldextract`, private domains included: `evil.web.app` and `other.web.app` are different groups).

## Results

`StratifiedGroupKFold`, 5 folds grouped by base domain, mean over folds (± standard deviation for F1). Phishing is the positive class, threshold 0.5. PR-AUC and ROC-AUC use the predicted probability (for the rule: the number of dots). The last column scores only hostnames without a subdomain, where counting dots does not help.

| Model | Precision | Recall | F1 | PR-AUC | ROC-AUC | False positive rate | F1, no subdomain |
|---|---|---|---|---|---|---|---|
| Rule: 2+ dots = phishing | 0.653 | **0.829** | 0.730 ± 0.006 | 0.623 | 0.687 | 44.1% | 0.793 |
| Logistic regression | 0.731 | 0.700 | 0.715 ± 0.018 | 0.772 | 0.774 | 25.7% | 0.750 |
| Random forest | **0.797** | 0.723 | **0.758 ± 0.021** | **0.855** | **0.839** | **18.5%** | **0.812** |
| Gradient boosting | 0.790 | 0.723 | 0.755 ± 0.020 | 0.850 | 0.837 | 19.2% | 0.808 |

Tree models cut false positives from 44% (rule) to about 19%. Logistic regression no longer beats the rule. The hostname alone carries a limited signal: about one legitimate site in five is still flagged.

Random forest, out-of-fold predictions on all 31,382 hostnames (each predicted by a model that never saw it):

| | Predicted legitimate | Predicted phishing |
|---|---|---|
| **Legitimate** | 12,786 | 2,905 |
| **Phishing** | 4,340 | 11,351 |

### Temporal test

Cross-validation mixes phishing from the same days. To check whether the model works *tomorrow*, the saved v1.1 model (not retrained) was run on PhishTank downloaded on 2026-12-17, keeping only phishing submitted after 2026-12-11 and never seen in training (`python -m src.temporal --download --after 2026-12-11`).

| New phishing hostnames (939) | Hostnames | Recall |
|---|---|---|
| All | 939 | 70.6% |
| Base domain already seen in training | 196 | 87.8% |
| Base domain never seen | 743 | 66.1% |
| With subdomain | 586 | 88.9% |
| Without subdomain | 353 | **40.2%** |

On 939 never-seen legitimate hostnames (same subdomain share) the false positive rate is 25.9%: precision 0.732, recall 0.706, **F1 0.719** against 0.758 in cross-validation. The model degrades moderately over one week; its weak spot is phishing on a freshly registered domain without a subdomain, where it catches fewer than half.

### Error analysis

`python -m src.errors` breaks down the out-of-fold errors of the Random Forest.

| Segment | Hostnames | False positive rate | Recall |
|---|---|---|---|
| No subdomain | 19,570 | 3.3% | 70.6% |
| With subdomain | 11,812 | **43.7%** | 75.2% |
| On a free hosting platform | 6,969 | – (no legitimate) | 93.6% |
| Not on a free hosting platform | 24,413 | 18.5% | **55.4%** |
| Hostname 1–10 characters | 2,876 | 0.6% | 1.7% |
| Hostname 31+ characters | 5,727 | 47.0% | 96.5% |

- **Almost all false positives are legitimate hostnames with a subdomain**, mostly technical ones with random IDs (`us01xmpp-xsrsrv-container20.zoom.us`, `a201836.reutersmedia.net`): to a lexical model they look exactly like phishing.
- **Free hosting platforms inflate recall.** Off those platforms the model catches 55% of phishing. Part of the 94% on platforms is learned from the platform itself, since the dataset has no legitimate sites there.
- **Length is the dominant signal**: short phishing hostnames (`pw6jntnd.xyz`, `exchange24.pro`) are almost never caught, long legitimate ones are often flagged.
- **Some phishing cannot be seen from the hostname**: PhishTank lists pages hosted on legitimate services (`fr.wix.com`, `ib.adnxs.com`), whose hostname is legitimate by construction.

### Rejected alternative
PhiUSIIL (UCI, 2024) was evaluated as a legitimate source and rejected: 100% of its legitimate URLs are `www.domain.tld` homepages, only 2.8% have a real subdomain (mostly `.edu`/`.gov`), so it would reintroduce the same bias.

## Limitations

- Hostname only: no path, page content, certificate or domain age.
- Free hosting platforms (`web.app`, `firebaseapp.com`, …) have phishing examples but no legitimate counterpart, so the model can still associate them with phishing.
- Legitimate subdomains come from DNS traffic (Umbrella) and include technical hostnames (CDN, APIs) that users do not visit directly.
- Keyword features match legitimate sites too; keyword and brand features cover only a few percent of phishing hostnames. Brand names count only outside the brand's own domain (`paypal.com` is not flagged, `paypal-login.web.app` is).
- About one legitimate hostname in five is flagged, and more than two in five among hostnames with a subdomain: e.g. `login.microsoftonline.com` scores 0.77. Treat the score as a signal, not a verdict.
- Phishing on a new domain without a subdomain is caught less than half the time (temporal test: 40%).
- Phishing hosted on legitimate services (`wix.com`, ad networks) has a legitimate hostname and cannot be detected here.
- Data snapshot of December 2026: phishing changes fast. After one week F1 dropped from 0.758 to 0.719 (temporal test).

## Roadmap
- [x] v0.1 – data, feature extraction, baseline
- [x] v0.2 – debiased dataset, model comparison and evaluation
- [x] v0.3 – FastAPI, web interface, Docker
- [x] v1.0 – documentation, results, and limitations
- [x] v1.1 – reproducible data snapshot with SHA-256 checks
- [ ] v1.2 – temporal test ✅, error analysis ✅, calibrated threshold, typosquatting features

## Structure
```text
src/        source code (download, data loading, feature extraction, training, API, web page in src/static)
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

pip install -r requirements-dev.txt   # runtime + tests, notebook, plots
```

`requirements.txt` holds only what the API needs at runtime (it is what the Docker image installs).

## API
`src/api.py` exposes the final Random Forest (trained on the whole dataset by `python -m src.train`, saved in `models/model.joblib`) through FastAPI. The API applies exactly the training pipeline, `extract_features(extract_hostname(url))`, so there is no train/serve skew.

```bash
uvicorn src.api:app --reload
```

```bash
curl -X POST http://127.0.0.1:8000/predict \
  -H "Content-Type: application/json" \
  -d '{"url": "https://paypal-account-verify-login.web.app/x"}'
# {"url": "...", "hostname": "paypal-account-verify-login.web.app", "phishing_probability": 0.93, "is_phishing": true}
```

Open http://127.0.0.1:8000 for the web page: paste a URL and get the phishing probability. Interactive API docs at http://127.0.0.1:8000/docs. `GET /health` reports whether the model is loaded.

## Docker
The image serves the API with the model in `models/`, so get it first:

```bash
python -m src.download                               # or: python -m src.train
docker build -t phishing-url-detector .
docker run --rm -p 8000:8000 phishing-url-detector
```

Then open http://127.0.0.1:8000 (web page) or http://127.0.0.1:8000/docs (API). The container runs as a non-root user and has a health check on `/health`. The image installs the same pinned `scikit-learn` version used for training, which is required to load the model.

## Usage
Run every command from the project root.

Quick start, with the published snapshot (dataset + trained model):

```bash
python -m src.download          # data/processed/dataset.csv + models/model.joblib, SHA-256 checked
uvicorn src.api:app             # open http://127.0.0.1:8000
```

Full pipeline:

```bash
python -m src.download --raw    # raw sources into data/raw/ (see data/README.md)
python -m src.data    # build data/processed/dataset.csv
python -m src.train   # 5-fold comparison of rule, LR, RF and GB, then saves the final model
python -m src.errors  # error analysis on the out-of-fold predictions
python -m src.temporal --download --after 2026-12-11   # temporal test on today's PhishTank
pytest                # run the tests
```

The exploratory analysis is in `notebooks/01_eda.ipynb` (run on the v0.1 dataset).

## License
MIT; see `LICENSE`.
