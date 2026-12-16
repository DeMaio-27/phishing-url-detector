# Data

Data files are not versioned in git. There are two ways to get them.

## 1. Official snapshot (recommended)

```bash
python -m src.download
```

Downloads from the [v1.1 release](https://github.com/DeMaio-27/phishing-url-detector/releases/tag/v1.1) the exact files behind the README results, and checks their SHA-256:

- `data/processed/dataset.csv`: 31,382 hostnames, `label` 1 = phishing, 0 = legitimate.
- `models/model.joblib`: the final Random Forest.

With the snapshot you can run `python -m src.train`, the API and Docker without downloading the raw sources.

## 2. Raw sources (rebuild from scratch)

```bash
python -m src.download --raw   # data/raw/phishtank.csv, tranco.csv, umbrella.csv + manifest.json
python -m src.data             # data/processed/dataset.csv
```

| File | Source | Content |
|---|---|---|
| `phishtank.csv` | [PhishTank](https://phishtank.org) online-valid feed | verified phishing URLs |
| `tranco.csv` | [Tranco](https://tranco-list.eu) top 1M | registered domains (rank, domain) |
| `umbrella.csv` | [Cisco Umbrella](https://s3-us-west-1.amazonaws.com/umbrella-static/index.html) top 1M | DNS hostnames (rank, hostname) |

`manifest.json` records the download time, the Tranco list ID and the SHA-256 of each file. PhishTank and Umbrella change every day and keep no history, so a rebuilt dataset gives results close to, but not identical to, the README. The snapshot was built from PhishTank of 2026-12-11, Tranco of 2026-12-11 and Umbrella of 2026-12-14.

`src/data.py` keeps only Umbrella hostnames with a subdomain whose base domain is also in Tranco (Umbrella is DNS-based and contains technical and malicious hostnames), and samples them with the same dot distribution as the phishing hostnames with a subdomain.

## Attribution

- Phishing data: PhishTank.
- Tranco: V. Le Pochat et al., "Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation", NDSS 2019.
- Cisco Umbrella Popularity List, © Cisco.

The snapshot contains only hostnames derived from these public lists and is shared for research and education. It will be removed at the request of a data owner.
