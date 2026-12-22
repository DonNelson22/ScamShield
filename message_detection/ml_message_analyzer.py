
import joblib
from pathlib import Path

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "message_model.pkl"

model = joblib.load(MODEL_PATH)


def analyze_message_ml(message):

    if not isinstance(message, str) or not message.strip():
        return {"error": "Please enter a valid message."}

    prediction = model.predict([message])[0]

    probabilities = model.predict_proba([message])[0]

    class_names = model.classes_.tolist()

    confidence = float(
        probabilities[class_names.index(prediction)]
    )

    if prediction == "scam":
        risk = "Suspicious"
    else:
        risk = "No Obvious Warning Signs"

    return {
        "message": message,
        "ml_prediction": prediction,
        "confidence": round(confidence, 4),
        "risk": risk,
        "notice": (
            "Experimental ML model trained on a small sample dataset. "
            "This result does not guarantee that a message is safe."
        )
    }


if __name__ == "__main__":

    print("===== ScamShield ML Message Analyzer =====")

    message = input("\nEnter a message: ")

    result = analyze_message_ml(message)

    for key, value in result.items():
        print(f"{key}: {value}")
