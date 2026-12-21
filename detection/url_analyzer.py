import re
import ipaddress
import joblib
from urllib.parse import urlparse

# Load trained ML model
model = joblib.load("models/phishing_model.pkl")


def analyze_url(url):

    url = url.strip()

    if not url:
        return {"error": "Please enter a URL"}

    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    try:
        parsed = urlparse(url)
        domain = parsed.hostname

        if not domain:
            return {"error": "Invalid URL"}

        domain = domain.lower()

    except ValueError:
        return {"error": "Invalid URL"}

    features = {
        "url_length": len(url),
        "uses_https": parsed.scheme == "https",
        "contains_ip": False,
        "contains_at_symbol": "@" in parsed.netloc,
        "contains_suspicious_words": bool(
            re.search(
                r"login|verify|update|banking|password|secure",
                url,
                re.IGNORECASE
            )
        ),
        "subdomain_count": max(0, len(domain.split(".")) - 2)
    }

    try:
        ipaddress.ip_address(domain)
        features["contains_ip"] = True
    except ValueError:
        pass

    risk_points = 0

    if features["url_length"] > 100:
        risk_points += 1

    if features["contains_ip"]:
        risk_points += 2

    if features["contains_at_symbol"]:
        risk_points += 2

    if features["contains_suspicious_words"]:
        risk_points += 1

    if features["subdomain_count"] > 3:
        risk_points += 1

    # Machine Learning prediction
    ml_prediction = model.predict([url])[0]
    ml_probabilities = model.predict_proba([url])[0]

    classes = model.classes_.tolist()
    phishing_index = classes.index("phishing")
    phishing_probability = float(ml_probabilities[phishing_index])

    # Combined result
    if ml_prediction == "phishing" or risk_points >= 3:
        risk = "Suspicious"
    else:
        risk = "No obvious warning signs"

    return {
        "url": url,
        "domain": domain,
        "features": features,
        "risk_points": risk_points,
        "ml_prediction": ml_prediction,
        "phishing_probability": round(phishing_probability, 4),
        "risk": risk,
        "notice": "Experimental model. This result does not guarantee that a URL is safe."
    }


if __name__ == "__main__":

    print("\n===== ScamShield URL Analyzer =====")

    user_url = input("Enter URL to analyse: ")

    result = analyze_url(user_url)

    for key, value in result.items():
        print(f"{key}: {value}")
