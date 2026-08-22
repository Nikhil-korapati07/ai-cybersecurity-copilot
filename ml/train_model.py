import re
import joblib
import numpy as np
import pandas as pd

from urllib.parse import urlparse

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report


# ============================================================
# 1. URL FEATURE EXTRACTION
# ============================================================

SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "password",
    "bank",
    "signin",
    "confirm",
    "wallet",
    "payment",
    "crypto",
    "billing",
    "authorize",
]


def is_ip_address(hostname):
    if not hostname:
        return 0

    parts = hostname.split(".")

    return int(
        len(parts) == 4
        and all(part.isdigit() for part in parts)
    )


def extract_features(url):
    """
    Extract lexical features directly from a URL.

    These are the same features that will be used
    later when the live FastAPI endpoint receives a URL.
    """

    url = str(url).strip()

    parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    url_lower = url.lower()

    # Remove protocol for some character calculations
    url_without_protocol = re.sub(
        r"^https?://",
        "",
        url_lower
    )

    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)

    suspicious_keyword_count = sum(
        keyword in url_lower
        for keyword in SUSPICIOUS_KEYWORDS
    )

    feature_values = [
        len(url),
        len(hostname),
        len(path),
        len(query),

        hostname.count("."),
        hostname.count("-"),

        url.count("@"),
        url.count("?"),
        url.count("="),
        url.count("&"),
        url.count("%"),

        digits,
        letters,

        url.count("/"),

        is_ip_address(hostname),

        int(parsed.scheme.lower() == "https"),

        suspicious_keyword_count,

        int("@" in url),
        int(".." in url),

        len(hostname.split(".")),

        url_without_protocol.count("."),
    ]

    return feature_values


FEATURE_NAMES = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",

    "dot_count",
    "hyphen_count",

    "at_count",
    "question_count",
    "equal_count",
    "ampersand_count",
    "percent_count",

    "digit_count",
    "letter_count",

    "slash_count",

    "is_ip_address",

    "is_https",

    "suspicious_keyword_count",

    "has_at_symbol",
    "has_double_dot",

    "subdomain_count",

    "dot_count_without_protocol",
]


# ============================================================
# 2. LOAD DATASET
# ============================================================

print("=" * 60)
print("AI CYBERSECURITY COPILOT")
print("Phishing Detection Model Training")
print("=" * 60)

print("\nLoading PhiUSIIL dataset...")

try:
    from ucimlrepo import fetch_ucirepo

    dataset = fetch_ucirepo(id=967)

    urls = dataset.data.features["URL"]
    labels = dataset.data.targets["label"]

    print("Dataset loaded successfully.")

except Exception as error:
    print("\nERROR: Could not load the UCI dataset.")
    print("Make sure the required packages are installed.")
    print("\nError:", error)
    raise


# ============================================================
# 3. PREPARE DATA
# ============================================================

data = pd.DataFrame({
    "url": urls,
    "label": labels
})

data = data.dropna()

data["url"] = data["url"].astype(str)

print("\nTotal records:", len(data))

print("\nClass distribution:")

print(
    data["label"]
    .value_counts()
    .sort_index()
)


# ============================================================
# 4. EXTRACT URL FEATURES
# ============================================================

print("\nExtracting URL features...")

X = np.array(
    [
        extract_features(url)
        for url in data["url"]
    ],
    dtype=np.float32
)

y = data["label"].astype(int).to_numpy()

print(
    "Feature matrix shape:",
    X.shape
)

print(
    "Number of features:",
    len(FEATURE_NAMES)
)


# ============================================================
# 5. TRAIN / TEST SPLIT
# ============================================================

print("\nSplitting dataset...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print("Training samples:", len(X_train))
print("Testing samples :", len(X_test))


# ============================================================
# 6. TRAIN RANDOM FOREST MODEL
# ============================================================

print("\nTraining Random Forest model...")
print("This may take a little while.")

model = RandomForestClassifier(
    n_estimators=250,
    max_depth=18,
    min_samples_split=4,
    min_samples_leaf=2,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)

model.fit(
    X_train,
    y_train
)

print("Model training completed.")


# ============================================================
# 7. EVALUATE MODEL
# ============================================================

print("\nEvaluating model...")

predictions = model.predict(X_test)

accuracy = accuracy_score(
    y_test,
    predictions
)

print(
    f"\nModel Accuracy: {accuracy * 100:.2f}%"
)

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        predictions,
        target_names=[
            "Phishing",
            "Legitimate"
        ]
    )
)


# ============================================================
# 8. DISPLAY FEATURE IMPORTANCE
# ============================================================

print("\nFeature Importance:")

importance = pd.DataFrame({
    "feature": FEATURE_NAMES,
    "importance": model.feature_importances_
})

importance = importance.sort_values(
    "importance",
    ascending=False
)

for _, row in importance.iterrows():
    print(
        f"{row['feature']:30s} "
        f"{row['importance']:.4f}"
    )


# ============================================================
# 9. SAVE MODEL
# ============================================================

MODEL_PATH = "ml/phishing_model.joblib"

model_package = {
    "model": model,
    "feature_names": FEATURE_NAMES,
    "suspicious_keywords": SUSPICIOUS_KEYWORDS,
}

joblib.dump(
    model_package,
    MODEL_PATH
)

print("\n" + "=" * 60)
print("MODEL SAVED SUCCESSFULLY")
print("=" * 60)

print(
    f"\nSaved to: {MODEL_PATH}"
)

print("\nTraining process completed successfully.")