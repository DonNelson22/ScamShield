
import re

from message_detection.ml_message_analyzer import analyze_message_ml
from message_detection.rule_message_analyzer import analyze_message
from detection.url_analyzer import analyze_url


def extract_urls(message):
    pattern = r'https?://[^\s<>"\']+'

    urls = re.findall(pattern, message, flags=re.IGNORECASE)

    # Remove common punctuation at the end of a URL
    return list(dict.fromkeys(
        url.rstrip(".,!?;:)]}") for url in urls
    ))


def analyze_message_combined(message):

    if not isinstance(message, str) or not message.strip():
        return {"error": "Please enter a valid message."}

    # 1. Rule-based message analysis
    rule_result = analyze_message(message)

    # 2. Machine learning message analysis
    ml_result = analyze_message_ml(message)

    if "error" in rule_result:
        return rule_result

    if "error" in ml_result:
        return ml_result

    # 3. Extract URLs from the message
    extracted_urls = extract_urls(message)

    # 4. Analyze each extracted URL
    url_results = []

    for url in extracted_urls:
        try:
            result = analyze_url(url)
            url_results.append(result)
        except Exception:
            url_results.append({
                "url": url,
                "risk": "Analysis Error",
                "notice": "URL analysis could not be completed."
            })

    # 5. Determine combined risk
    rule_points = rule_result["risk_points"]
    ml_prediction = ml_result["ml_prediction"]

    suspicious_url = any(
        result.get("risk") == "Suspicious"
        for result in url_results
    )

    if rule_points >= 3 and ml_prediction == "scam":
        final_risk = "High Suspicion"

    elif suspicious_url:
        final_risk = "High Suspicion"

    elif rule_points >= 1 or ml_prediction == "scam":
        final_risk = "Needs Caution"

    else:
        final_risk = "No Obvious Warning Signs"

    return {
        "message": message,
        "final_risk": final_risk,
        "rule_based_risk": rule_result["risk"],
        "rule_based_points": rule_points,
        "ml_prediction": ml_prediction,
        "ml_confidence": ml_result["confidence"],
        "detected_indicators": rule_result["detected_indicators"],
        "extracted_urls": extracted_urls,
        "url_analysis": url_results,
        "notice": (
            "Experimental combined message and URL analysis. "
            "Results do not guarantee that a message or URL is safe. "
            "Submitted URLs are not opened automatically."
        )
    }


if __name__ == "__main__":

    print("\n===== ScamShield Combined Analyzer =====")

    message = input("\nEnter a message: ")

    result = analyze_message_combined(message)

    print("\n===== Analysis Result =====")

    for key, value in result.items():
        print(f"{key}: {value}")
