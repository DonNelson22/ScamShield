
from fastapi import FastAPI
from pydantic import BaseModel, HttpUrl
from detection.url_analyzer import analyze_url

app = FastAPI(
    title="ScamShield API",
    description="AI-powered cybersecurity assistant",
    version="1.0"
)


class URLRequest(BaseModel):
    url: str


@app.get("/")
def home():
    return {
        "project": "ScamShield",
        "status": "Running"
    }


@app.post("/analyze")
def analyze(request: URLRequest):

    result = analyze_url(request.url)

    return result
