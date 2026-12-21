
from urllib.parse import urlparse
import ipaddress
import re


def analyze_url(url):

    # Validate input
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

    # Extract URL features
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

    # Check whether the hostname is an IP address
    try:
        ipaddress.ip_address(domain)
        features["contains_ip"] = True
    except ValueError:
        pass

    # Calculate initial rule-based risk score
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

    # Preliminary classification
    if risk_points >= 3:
        risk = "Suspicious"
    else:
        risk = "No obvious warning signs"

    return {
        "url": url,
        "domain": domain,
        "features": features,
        "risk_points": risk_points,
        "risk": risk
    }


if __name__ == "__main__":

    print("\n===== ScamShield URL Analyzer =====")

    user_url = input("\nEnter URL to analyse: ")

    result = analyze_url(user_url)

    print("\n===== Analysis Result =====")

    for key, value in result.items():
        print(f"{key}: {value}")
