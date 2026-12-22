
import os
import hmac
import hashlib

from pydantic import BaseModel
from dotenv import load_dotenv
from fastapi import FastAPI, Request, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware

from detection.url_analyzer import analyze_url
from message_detection.message_analyzer import analyze_message_combined

load_dotenv()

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


# WhatsApp webhook verification
@app.get("/webhook")
def verify_webhook(
    mode: str = Query(default="", alias="hub.mode"),
    token: str = Query(default="", alias="hub.verify_token"),
    challenge: str = Query(default="", alias="hub.challenge")
):
    verify_token = os.getenv("WHATSAPP_VERIFY_TOKEN")

    if (
        mode == "subscribe"
        and verify_token
        and hmac.compare_digest(token, verify_token)
    ):
        return int(challenge)

    raise HTTPException(
        status_code=403,
        detail="Webhook verification failed"
    )


# Verify incoming webhook signature
def verify_signature(body: bytes, signature: str):

    app_secret = os.getenv("META_APP_SECRET")

    if not app_secret or not signature:
        return False

    expected_signature = "sha256=" + hmac.new(
        app_secret.encode("utf-8"),
        body,
        hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(
        expected_signature,
        signature
    )


# Receive WhatsApp messages
@app.post("/webhook")
async def receive_webhook(request: Request):

    body = await request.body()

    signature = request.headers.get(
        "X-Hub-Signature-256", ""
    )

    if not verify_signature(body, signature):
        raise HTTPException(
            status_code=401,
            detail="Invalid webhook signature"
        )

    try:
        payload = await request.json()
    except Exception:
        raise HTTPException(
            status_code=400,
            detail="Invalid JSON payload"
        )

    results = []

    for entry in payload.get("entry", []):

        for change in entry.get("changes", []):

            value = change.get("value", {})

            for message in value.get("messages", []):

                if message.get("type") != "text":
                    continue

                text = message.get("text", {}).get("body", "")

                if not text.strip():
                    continue

                analysis = analyze_message_combined(text)

                results.append({
                    "message_id": message.get("id"),
                    "analysis": analysis
                })

    return {
        "status": "received",
        "processed_messages": len(results),
        "results": results
    }
