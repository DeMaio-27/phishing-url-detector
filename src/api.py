from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from src.predict import MODEL_PATH, load_model, predict_url

INDEX_PAGE = Path(__file__).resolve().parent / "static" / "index.html"


class PredictRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048, examples=["https://login.example.com/verify"])


class PredictResponse(BaseModel):
    url: str
    hostname: str
    phishing_probability: float
    is_phishing: bool


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Il modello si carica una sola volta all'avvio, non a ogni richiesta.
    if not hasattr(app.state, "model"):
        app.state.model = load_model(MODEL_PATH) if MODEL_PATH.exists() else None
    yield


app = FastAPI(
    title="Phishing URL Detector",
    description="Stima la probabilita' che un URL sia phishing guardando solo l'hostname.",
    version="1.0.0",
    lifespan=lifespan,
)


@app.get("/", include_in_schema=False)
def index():
    return FileResponse(INDEX_PAGE)


@app.get("/health")
def health(request: Request):
    return {"status": "ok", "model_loaded": request.app.state.model is not None}


@app.post("/predict", response_model=PredictResponse)
def predict(body: PredictRequest, request: Request):
    model = request.app.state.model

    if model is None:
        raise HTTPException(status_code=503, detail="Modello non trovato: lancia prima python -m src.train.")

    try:
        return predict_url(body.url, model)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
