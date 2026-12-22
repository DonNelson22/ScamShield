
import pandas as pd
import joblib

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, accuracy_score


# Dataset location
DATASET_PATH = "dataset/messages/messages.csv"

# Load dataset
data = pd.read_csv(DATASET_PATH)

# Validate dataset
if not {"message", "label"}.issubset(data.columns):
    raise ValueError("Dataset must contain message and label columns.")

data = data.dropna(subset=["message", "label"])

if data["label"].nunique() != 2:
    raise ValueError("Dataset must contain two classes: scam and legitimate.")

print("Dataset loaded successfully!")
print("\nClass distribution:")
print(data["label"].value_counts())

# Split dataset
X_train, X_test, y_train, y_test = train_test_split(
    data["message"],
    data["label"],
    test_size=0.20,
    random_state=42,
    stratify=data["label"]
)

# Create ML pipeline
model = Pipeline([
    (
        "tfidf",
        TfidfVectorizer(
            lowercase=True,
            ngram_range=(1, 2)
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            class_weight="balanced"
        )
    )
])

# Train model
print("\nTraining message detection model...")
model.fit(X_train, y_train)

# Evaluate model
predictions = model.predict(X_test)

print("\nAccuracy:", accuracy_score(y_test, predictions))

print("\nClassification Report:")
print(classification_report(
    y_test,
    predictions,
    zero_division=0
))

# Save model
joblib.dump(model, "models/message_model.pkl")

print("\nModel saved successfully!")
print("Location: models/message_model.pkl")
