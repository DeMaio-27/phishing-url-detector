# Dati

I dataset non sono versionati. Scaricare in `data/raw/`:

- Phishing: PhishTank `online-valid.csv` (http://data.phishtank.com/data/online-valid.csv), scaricato l'11/12/2026.
- Legittimi: Tranco top-1m (https://tranco-list.eu/top-1m.csv.zip), estratto in `top-1m.csv` (colonne: rank, domain, senza intestazione).

Il dataset elaborato (`data/processed/dataset.csv`) si genera con `python -m src.data`.