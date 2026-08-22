from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from urllib.parse import urlparse
from pathlib import Path

import re
import joblib


# ============================================================
# APPLICATION SETUP
# ============================================================

app = FastAPI(
    title="AI Cybersecurity Copilot API",
    description="Backend API for real-time cybersecurity threat detection and risk assessment.",
    version="0.2.0"
)


# ============================================================
# CORS CONFIGURATION
# ============================================================

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============================================================
# REQUEST MODEL
# ============================================================

class URLRequest(BaseModel):
    url: str


class BehaviorRequest(BaseModel):
    login_hour: float
    login_frequency: float
    failed_login_attempts: float
    session_duration_minutes: float
    resources_accessed: float
    data_transfer_mb: float
    request_frequency: float
    new_device: int
    new_location: int


# ============================================================
# LOAD TRAINED MACHINE LEARNING MODEL
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = PROJECT_ROOT / "ml" / "phishing_model.joblib"
# ============================================================
# LOAD ANOMALY DETECTION MODEL
# ============================================================

ANOMALY_MODEL_PATH = PROJECT_ROOT / "ml" / "anomaly_model.joblib"

try:
    anomaly_model_package = joblib.load(ANOMALY_MODEL_PATH)

    anomaly_model = anomaly_model_package["model"]

    ANOMALY_FEATURE_NAMES = anomaly_model_package.get(
        "feature_names",
        []
    )

    ANOMALY_MODEL_STATUS = "loaded"

    print("=" * 60)
    print("Isolation Forest Anomaly Model Loaded Successfully")
    print(f"Anomaly model path: {ANOMALY_MODEL_PATH}")
    print(
        f"Anomaly features loaded: "
        f"{len(ANOMALY_FEATURE_NAMES)}"
    )
    print("=" * 60)

except Exception as error:

    anomaly_model = None
    ANOMALY_FEATURE_NAMES = []

    ANOMALY_MODEL_STATUS = "error"

    print("=" * 60)
    print("ERROR: COULD NOT LOAD ANOMALY MODEL")
    print("=" * 60)
    print("Expected anomaly model location:")
    print(ANOMALY_MODEL_PATH)
    print("Error:", error)
    print("=" * 60)


try:
    model_package = joblib.load(MODEL_PATH)

    model = model_package["model"]

    FEATURE_NAMES = model_package.get(
        "feature_names",
        []
    )

    SUSPICIOUS_KEYWORDS = model_package.get(
        "suspicious_keywords",
        [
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
    )

    MODEL_STATUS = "loaded"

    print("=" * 60)
    print("AI CYBERSECURITY COPILOT")
    print("Random Forest ML Model Loaded Successfully")
    print("=" * 60)
    print(f"Model path: {MODEL_PATH}")
    print(f"Features loaded: {len(FEATURE_NAMES)}")
    print("=" * 60)


except Exception as error:

    model = None
    FEATURE_NAMES = []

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

    MODEL_STATUS = "error"

    print("=" * 60)
    print("ERROR: COULD NOT LOAD ML MODEL")
    print("=" * 60)
    print("Expected model location:")
    print(MODEL_PATH)
    print("Error:", error)
    print("=" * 60)


# ============================================================
# BASIC ROUTES
# ============================================================

@app.get("/")
def root():

    return {
        "message": "AI Cybersecurity Copilot API is running",
        "ml_model": MODEL_STATUS
    }


@app.get("/health")
def health_check():

    return {
        "status": "healthy",
        "ml_model": MODEL_STATUS
    }


# ============================================================
# FEATURE EXTRACTION
# ============================================================

def is_ip_address(hostname: str) -> int:

    if not hostname:
        return 0

    parts = hostname.split(".")

    return int(
        len(parts) == 4
        and all(
            part.isdigit()
            for part in parts
        )
    )


def extract_features(url: str):

    """
    Extract exactly the same 21 lexical features
    that were used while training the Random Forest model.
    """

    url = str(url).strip()

    parsed = urlparse(url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    url_lower = url.lower()

    # Remove protocol for character calculations
    url_without_protocol = re.sub(
        r"^https?://",
        "",
        url_lower
    )

    digits = sum(
        c.isdigit()
        for c in url
    )

    letters = sum(
        c.isalpha()
        for c in url
    )

    suspicious_keyword_count = sum(
        keyword in url_lower
        for keyword in SUSPICIOUS_KEYWORDS
    )

    feature_values = [

        # 1
        len(url),

        # 2
        len(hostname),

        # 3
        len(path),

        # 4
        len(query),

        # 5
        hostname.count("."),

        # 6
        hostname.count("-"),

        # 7
        url.count("@"),

        # 8
        url.count("?"),

        # 9
        url.count("="),

        # 10
        url.count("&"),

        # 11
        url.count("%"),

        # 12
        digits,

        # 13
        letters,

        # 14
        url.count("/"),

        # 15
        is_ip_address(hostname),

        # 16
        int(
            parsed.scheme.lower() == "https"
        ),

        # 17
        suspicious_keyword_count,

        # 18
        int("@" in url),

        # 19
        int(".." in url),

        # 20
        len(hostname.split(".")),

        # 21
        url_without_protocol.count("."),
    ]

    return feature_values


# ============================================================
# EXPLAINABLE SECURITY INDICATORS
# ============================================================

def get_security_indicators(url: str):

    parsed = urlparse(url)

    hostname = parsed.hostname or ""

    indicators = []

    # --------------------------------------------------------
    # HTTPS
    # --------------------------------------------------------

    if parsed.scheme.lower() != "https":

        indicators.append(
            "Website does not use HTTPS"
        )


    # --------------------------------------------------------
    # IP ADDRESS
    # --------------------------------------------------------

    if is_ip_address(hostname):

        indicators.append(
            "URL uses an IP address instead of a domain name"
        )


    # --------------------------------------------------------
    # SUSPICIOUS KEYWORDS
    # --------------------------------------------------------

    url_lower = url.lower()

    found_keywords = []

    for keyword in SUSPICIOUS_KEYWORDS:

        if keyword in url_lower:

            found_keywords.append(keyword)

    if found_keywords:

        indicators.append(
            "URL contains suspicious keywords: "
            + ", ".join(found_keywords)
        )


    # --------------------------------------------------------
    # MULTIPLE HYPHENS
    # --------------------------------------------------------

    if hostname.count("-") >= 3:

        indicators.append(
            "Domain contains multiple hyphens"
        )


    # --------------------------------------------------------
    # MULTIPLE SUBDOMAINS
    # --------------------------------------------------------

    if (
        not is_ip_address(hostname)
        and hostname.count(".") >= 3
    ):

        indicators.append(
            "Domain contains an unusually high number of subdomains"
        )


    # --------------------------------------------------------
    # ENCODED CHARACTERS
    # --------------------------------------------------------

    if "%" in url:

        indicators.append(
            "URL contains encoded characters"
        )


    # --------------------------------------------------------
    # @ SYMBOL
    # --------------------------------------------------------

    if "@" in url:

        indicators.append(
            "URL contains '@' symbol"
        )


    # --------------------------------------------------------
    # LONG URL
    # --------------------------------------------------------

    if len(url) > 100:

        indicators.append(
            "URL is unusually long"
        )


    return indicators


# ============================================================
# MACHINE LEARNING ANALYSIS
# ============================================================

def analyze_with_ml(url: str):

    if model is None:

        raise RuntimeError(
            "Machine learning model is not loaded."
        )


    # --------------------------------------------------------
    # Extract the same features used during training
    # --------------------------------------------------------

    features = extract_features(url)


    # --------------------------------------------------------
    # Generate ML prediction
    # --------------------------------------------------------

    prediction = model.predict(
        [features]
    )[0]


    # --------------------------------------------------------
    # Get probability for each class
    # --------------------------------------------------------

    probabilities = model.predict_proba(
        [features]
    )[0]


    # The training script uses:
    #
    # 0 = Phishing
    # 1 = Legitimate
    #
    # Find the corresponding probability safely.

    phishing_probability = 0.0
    legitimate_probability = 0.0

    for class_value, probability in zip(
        model.classes_,
        probabilities
    ):

        if int(class_value) == 0:

            phishing_probability = float(
                probability
            )

        elif int(class_value) == 1:

            legitimate_probability = float(
                probability
            )


    # --------------------------------------------------------
    # Convert phishing probability to risk score
    # --------------------------------------------------------

    risk_score = round(
        phishing_probability * 100
    )

    risk_score = max(
        0,
        min(
            risk_score,
            100
        )
    )


    # --------------------------------------------------------
    # Determine risk level
    # --------------------------------------------------------

    if risk_score >= 70:

        risk_level = "HIGH"

        verdict = "Potential Phishing URL"


    elif risk_score >= 31:

        risk_level = "MEDIUM"

        verdict = "Suspicious URL"


    else:

        risk_level = "LOW"

        verdict = "Likely Safe URL"


    # --------------------------------------------------------
    # ML confidence
    # --------------------------------------------------------

    ml_confidence = round(
        max(
            phishing_probability,
            legitimate_probability
        ) * 100,
        2
    )


    # --------------------------------------------------------
    # Explainable indicators
    # --------------------------------------------------------

    indicators = get_security_indicators(
        url
    )


    return {

        "url": url,

        "risk_score": risk_score,

        "risk_level": risk_level,

        "verdict": verdict,

        "ml_confidence": ml_confidence,

        "phishing_probability": round(
            phishing_probability * 100,
            2
        ),

        "legitimate_probability": round(
            legitimate_probability * 100,
            2
        ),

        "detection_engine": (
            "Random Forest ML Model"
        ),

        "security_indicators": indicators,

        "feature_count": len(features),
    }


# ============================================================
# ANALYZE URL ENDPOINT
# ============================================================
# ============================================================
# ANOMALY DETECTION
# ============================================================

def analyze_user_behavior(data: BehaviorRequest):

    if anomaly_model is None:
        raise RuntimeError(
            "Anomaly detection model is not loaded."
        )

    features = [
        data.login_hour,
        data.login_frequency,
        data.failed_login_attempts,
        data.session_duration_minutes,
        data.resources_accessed,
        data.data_transfer_mb,
        data.request_frequency,
        data.new_device,
        data.new_location,
    ]

    prediction = anomaly_model.predict(
        [features]
    )[0]

    anomaly_score = anomaly_model.decision_function(
        [features]
    )[0]

    is_anomaly = bool(prediction == -1)

    if is_anomaly:
        risk_level = "HIGH"
        verdict = "Anomalous User Behavior Detected"
    else:
        risk_level = "LOW"
        verdict = "Normal User Behavior"

    return {
        "risk_level": risk_level,
        "verdict": verdict,
        "is_anomaly": bool(is_anomaly),
        "anomaly_score": float(round(float(anomaly_score), 4)),
        "detection_engine": "Isolation Forest",
        "feature_count": len(features),
        "features_analyzed": ANOMALY_FEATURE_NAMES,
    }

@app.post("/analyze-url")
def analyze_url_endpoint(
    request: URLRequest
):

    url = request.url.strip()

    if not url:

        return {
            "error": "URL cannot be empty"
        }


    # Automatically add scheme if user enters
    # something like google.com

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        url
    ):

        url = "https://" + url


    return analyze_with_ml(url)

# ============================================================
# USER BEHAVIOR ANALYSIS ENDPOINT
# ============================================================

@app.post("/analyze-behavior")
def analyze_behavior_endpoint(
    request: BehaviorRequest
):
    return analyze_user_behavior(request)