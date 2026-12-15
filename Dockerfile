# Immagine per servire l'API. Il modello va generato prima con: python -m src.train
FROM python:3.14-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# Prima le dipendenze: se cambia solo il codice, Docker riusa questo strato.
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY src/ src/
COPY models/model.joblib models/model.joblib

# Non eseguire l'API come root.
RUN useradd --create-home --uid 1000 app
USER app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=2)"

CMD ["uvicorn", "src.api:app", "--host", "0.0.0.0", "--port", "8000"]
