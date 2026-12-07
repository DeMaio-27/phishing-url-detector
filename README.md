# Phishing URL Detector

A machine-learning-based phishing URL classifier exposed through a REST API.

> Status: in development (defensive study project, using public data only).

## Objective
Given a URL, estimate the probability that it is a phishing URL using lexical features 
(length, special characters, entropy, TLD, etc.) and a classification model.

## Roadmap
- [ ] v0.1 – data, feature extraction, baseline
- [ ] v0.2 – model comparison and evaluation
- [ ] v0.3 – FastAPI, web interface, Docker
- [ ] v1.0 – documentation, results, and limitations

## Structure
```text
src/        source code (feature extraction, training, API)
tests/      automated tests
notebooks/  data exploration
data/       data (not versioned; see data/README.md)
models/     trained models (not versioned)
docs/       documentation and charts
```

## Setup
```bash
python -m venv .venv
source .venv/bin/activate   # Windows: .venv\\Scripts\\activate
pip install -r requirements.txt
```

## Results and Limitations
To be completed.

## License
MIT; see `LICENSE`.
