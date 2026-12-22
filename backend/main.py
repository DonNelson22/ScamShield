
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from detection.url_analyzer import analyze_url
from message_detection.message_analyzer import analyze_message_combined
app = FastAPI(
    title="ScamShield API",
    description="AI-powered cybersecurity assistant",
    version="1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class URLRequest(BaseModel):
    url: str

class MessageRequest(BaseModel):
    message: str

@app.get("/")
def home():
    return {
        "project": "ScamShield",
        "status": "Running"
    }

@app.post("/analyze")
def analyze(request: URLRequest):
    return analyze_url(request.url)

@app.post("/analyze-message")
def analyze_message_api(request: MessageRequest):
    return analyze_message_combined(request.message)