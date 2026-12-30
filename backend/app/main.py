from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from .scoring import analyze_message, analyze_url

app = FastAPI(title="PhishGuard API", version="0.1.0")

# Allow the React dev server to call the API.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_methods=["*"],
    allow_headers=["*"],
)


class UrlRequest(BaseModel):
    url: str = Field(min_length=3, max_length=2048)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze/url")
def analyze(req: UrlRequest):
    # Later: check the on-chain registry first, then write new verdicts to it.
    return analyze_url(req.url)


class MessageRequest(BaseModel):
    text: str = Field(min_length=3, max_length=20000)


@app.post("/analyze/message")
def analyze_msg(req: MessageRequest):
    try:
        return analyze_message(req.text)
    except RuntimeError as err:
        raise HTTPException(status_code=503, detail=str(err))
