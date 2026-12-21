import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score, classification_report

# Load dataset
data = pd.read_csv("dataset/phishing_urls.csv")

# Clean dataset
data = data.dropna(subset=["url", "label"])
data["url"] = data["url"].astype(str).str.strip()
data["label"] = data["label"].astype(str).str.strip().str.lower()
data = data[data["label"].isin(["phishing", "legitimate"])]
data = data.drop_duplicates(subset=["url"])

if data["label"].nunique() != 2:
    raise ValueError("Both classes are required.")

if data["label"].value_counts().min() < 2:
    raise ValueError("Each class needs at least two examples.")

# Split data
X_train, X_test, y_train, y_test = train_test_split(
    data["url"],
    data["label"],
    test_size=0.3,
    random_state=42,
    stratify=data["label"]
)

# Build model
model = Pipeline([
    ("tfidf", TfidfVectorizer(
        analyzer="char",
        ngram_range=(3, 5),
        max_features=10000
    )),
    ("classifier", LogisticRegression(
        max_iter=1000,
        class_weight="balanced"
    ))
])

# Train model
model.fit(X_train, y_train)

# Evaluate model
predictions = model.predict(X_test)

print("\n===== ScamShield ML Model =====")
print("Accuracy:", accuracy_score(y_test, predictions))
print("\nClassification Report:")
print(classification_report(y_test, predictions, zero_division=0))

# Save model
joblib.dump(model, "models/phishing_model.pkl")

print("\nScamShield model saved successfully!")
