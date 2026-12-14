# Dati

I dataset non sono versionati. Scaricare in `data/raw/`:

- Phishing: PhishTank `phishtank.csv` (http://data.phishtank.com/data/online-valid.csv), scaricato l'11/12/2026.
- Legittimi senza sottodominio: Tranco top-1m (https://tranco-list.eu/top-1m.csv.zip), estratto in `tranco.csv` (colonne: rank, domain, senza intestazione).
- Legittimi con sottodominio: Cisco Umbrella top-1m (https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip), estratto in `umbrella.csv` (colonne: rank, hostname, senza intestazione), scaricato il 14/12/2026.

Umbrella si basa sulle query DNS, quindi contiene anche hostname tecnici e domini malevoli. `src/data.py` tiene solo hostname con sottodominio il cui dominio base e' in Tranco, e li campiona con la stessa distribuzione di punti dei phishing con sottodominio.

Il dataset elaborato (`data/processed/dataset.csv`) si genera con `python -m src.data`.
