
import re

SCAM_PATTERNS = {
    "Urgent language": [
        r"\bact now\b",
        r"\bimmediately\b",
        r"\burgent\b",
        r"\bwithin 24 hours\b",
        r"\blast chance\b"
    ],
    "Prize or reward claims": [
        r"\byou have won\b",
        r"\bclaim your prize\b",
        r"\blottery winner\b",
        r"\bfree reward\b",
        r"\bcash prize\b"
    ],
    "Sensitive information requests": [
        r"\bshare your otp\b",
        r"\benter your otp\b",
        r"\bshare your password\b",
        r"\bverify your account\b",
        r"\bcard details\b"
    ],
    "Payment requests": [
        r"\bsend money\b",
        r"\bpay processing fee\b",
        r"\btransfer money\b",
        r"\bclaim fee\b",
        r"\bpayment required\b"
    ],
    "Suspicious link indicators": [
        r"https?://",
        r"\bbit\.ly\b",
        r"\btinyurl\.com\b"
    ]
}


def analyze_message(message):

    if not isinstance(message, str) or not message.strip():
        return {"error": "Please enter a message."}

    text = message.lower()
    detected_patterns = []
    risk_points = 0

    for category, patterns in SCAM_PATTERNS.items():

        if any(re.search(pattern, text) for pattern in patterns):
            detected_patterns.append(category)
            risk_points += 1

    if risk_points >= 3:
        risk = "High Suspicion"
    elif risk_points >= 1:
        risk = "Needs Caution"
    else:
        risk = "No Obvious Warning Signs"

    return {
        "message": message,
        "risk_points": risk_points,
        "risk": risk,
        "detected_indicators": detected_patterns,
        "notice": "Experimental rule-based analysis. A message without detected indicators is not guaranteed safe."
    }
