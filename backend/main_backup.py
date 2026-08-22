from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from urllib.parse import urlparse, quote
from pathlib import Path

import re
import os
import json
import joblib
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError


# ============================================================
# APPLICATION SETUP
# ============================================================

app = FastAPI(
    title="AI Cybersecurity Copilot API",
    description="Backend API for real-time cybersecurity threat detection and risk assessment.",
    version="0.3.0"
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
# REQUEST MODELS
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
# DATA BREACH REQUEST MODEL
# ============================================================

class BreachRequest(BaseModel):
    email: str


# ============================================================
# LOAD TRAINED MACHINE LEARNING MODEL
# ============================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

MODEL_PATH = PROJECT_ROOT / "ml" / "phishing_model.joblib"


# ============================================================
# THREAT INTELLIGENCE CONFIGURATION
# ============================================================

# Optional environment variables:
#   PHISHTANK_APP_KEY
#   GOOGLE_SAFE_BROWSING_API_KEY
#
# The system still works when these are not configured.
# In that case, the corresponding source is reported as
# "NOT_CONFIGURED" and the ML result remains the fallback.

PHISHTANK_APP_KEY = os.getenv("PHISHTANK_APP_KEY", "").strip()
GOOGLE_SAFE_BROWSING_API_KEY = os.getenv(
    "GOOGLE_SAFE_BROWSING_API_KEY",
    ""
).strip()

PHISHTANK_CHECK_URL = "https://checkurl.phishtank.com/checkurl/"
GOOGLE_SAFE_BROWSING_URL = (
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
)

THREAT_INTELLIGENCE_TIMEOUT = 5

# Supplementary heuristic only; it does not prove maliciousness.
BRAND_DOMAINS = {
    "paypal": {"paypal.com"},
    "icloud": {"icloud.com", "apple.com"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com"},
    "google": {"google.com"},
    "amazon": {"amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
}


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


# ============================================================
# LOAD PHISHING MODEL
# ============================================================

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
        "ml_model": MODEL_STATUS,
        "anomaly_model": ANOMALY_MODEL_STATUS,
        "threat_intelligence": {
            "phishtank": (
                "configured"
                if PHISHTANK_APP_KEY
                else "using unauthenticated lookup"
            ),
            "google_safe_browsing": (
                "configured"
                if GOOGLE_SAFE_BROWSING_API_KEY
                else "not configured"
            ),
        },
    }


@app.get("/health")
def health_check():

    return {
        "status": "healthy",
        "ml_model": MODEL_STATUS,
        "anomaly_model": ANOMALY_MODEL_STATUS,
        "threat_intelligence": {
            "phishtank": (
                "configured"
                if PHISHTANK_APP_KEY
                else "using unauthenticated lookup"
            ),
            "google_safe_browsing": (
                "configured"
                if GOOGLE_SAFE_BROWSING_API_KEY
                else "not configured"
            ),
        },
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
# THREAT INTELLIGENCE
# ============================================================

def _normalize_yes_no(value) -> bool:
    """Normalize common API yes/true representations."""
    return str(value).strip().lower() in {"true", "yes", "y", "1"}


def check_phishtank(url: str):
    """
    Check a URL against the live PhishTank database.

    PhishTank accepts a POST request containing the URL and returns
    whether the URL is present in its phishing database.
    """
    form_data = (
        "url=" + quote(url, safe="")
        + "&format=json"
    )

    if PHISHTANK_APP_KEY:
        form_data += "&app_key=" + quote(PHISHTANK_APP_KEY, safe="")

    request = Request(
        PHISHTANK_CHECK_URL,
        data=form_data.encode("utf-8"),
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "AI-Cybersecurity-Copilot/1.0",
        },
        method="POST",
    )

    try:
        with urlopen(
            request,
            timeout=THREAT_INTELLIGENCE_TIMEOUT
        ) as response:
            data = json.loads(
                response.read().decode("utf-8")
            )

        results = data.get("results", {})
        in_database = _normalize_yes_no(
            results.get("in_database", False)
        )
        verified = _normalize_yes_no(
            results.get("verified", False)
        )
        valid = _normalize_yes_no(
            results.get("valid", False)
        )

        return {
            "source": "PhishTank",
            "status": (
                "LISTED"
                if in_database
                else "NOT_LISTED"
            ),
            "confirmed_threat": bool(
                in_database and verified and valid
            ),
            "in_database": in_database,
            "verified": verified,
            "valid": valid,
            "phish_id": results.get("phish_id"),
            "detail_page": results.get("phish_detail_page"),
            "live_check": True,
        }

    except HTTPError as error:
        return {
            "source": "PhishTank",
            "status": "CHECK_FAILED",
            "confirmed_threat": False,
            "live_check": False,
            "error": f"HTTP {error.code}",
        }

    except (URLError, TimeoutError) as error:
        return {
            "source": "PhishTank",
            "status": "SERVICE_UNAVAILABLE",
            "confirmed_threat": False,
            "live_check": False,
            "error": str(error),
        }

    except Exception as error:
        return {
            "source": "PhishTank",
            "status": "CHECK_FAILED",
            "confirmed_threat": False,
            "live_check": False,
            "error": str(error),
        }


def check_google_safe_browsing(url: str):
    """
    Check a URL against Google Safe Browsing.

    Requires GOOGLE_SAFE_BROWSING_API_KEY.
    """
    if not GOOGLE_SAFE_BROWSING_API_KEY:
        return {
            "source": "Google Safe Browsing",
            "status": "NOT_CONFIGURED",
            "confirmed_threat": False,
            "live_check": False,
        }

    endpoint = (
        f"{GOOGLE_SAFE_BROWSING_URL}"
        f"?key={quote(GOOGLE_SAFE_BROWSING_API_KEY, safe='')}"
    )

    payload = {
        "client": {
            "clientId": "ai-cybersecurity-copilot",
            "clientVersion": "0.4.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["WINDOWS"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    request = Request(
        endpoint,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "AI-Cybersecurity-Copilot/1.0",
        },
        method="POST",
    )

    try:
        with urlopen(
            request,
            timeout=THREAT_INTELLIGENCE_TIMEOUT
        ) as response:
            data = json.loads(
                response.read().decode("utf-8")
            )

        matches = data.get("matches", [])
        threat_types = sorted(
            {
                str(match.get("threatType"))
                for match in matches
                if match.get("threatType")
            }
        )

        return {
            "source": "Google Safe Browsing",
            "status": "UNSAFE" if matches else "NO_MATCH",
            "confirmed_threat": bool(matches),
            "threat_types": threat_types,
            "matches": matches,
            "live_check": True,
        }

    except HTTPError as error:
        return {
            "source": "Google Safe Browsing",
            "status": "CHECK_FAILED",
            "confirmed_threat": False,
            "live_check": False,
            "error": f"HTTP {error.code}",
        }

    except (URLError, TimeoutError) as error:
        return {
            "source": "Google Safe Browsing",
            "status": "SERVICE_UNAVAILABLE",
            "confirmed_threat": False,
            "live_check": False,
            "error": str(error),
        }

    except Exception as error:
        return {
            "source": "Google Safe Browsing",
            "status": "CHECK_FAILED",
            "confirmed_threat": False,
            "live_check": False,
            "error": str(error),
        }


def get_brand_impersonation_indicator(url: str):
    """
    Supplementary heuristic for obvious brand impersonation.
    It does not declare a URL malicious.
    """
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower().rstrip(".")

    if not hostname or is_ip_address(hostname):
        return None

    labels = set(
        label for label in re.split(r"[.\-]", hostname)
        if label
    )

    for brand, official_domains in BRAND_DOMAINS.items():
        if brand not in labels:
            continue

        is_official = any(
            hostname == domain
            or hostname.endswith("." + domain)
            for domain in official_domains
        )

        if not is_official:
            return {
                "brand": brand,
                "hostname": hostname,
                "reason": (
                    f"Domain contains '{brand}' but is not "
                    "an identified official domain"
                ),
            }

    return None


def check_threat_intelligence(url: str):
    """
    Run independent threat-intelligence checks.
    External-service failures never disable the ML detector.
    """
    phishtank = check_phishtank(url)
    google_safe_browsing = check_google_safe_browsing(url)
    brand_impersonation = get_brand_impersonation_indicator(url)

    confirmed_sources = []

    if phishtank.get("confirmed_threat"):
        confirmed_sources.append("PhishTank")

    if google_safe_browsing.get("confirmed_threat"):
        confirmed_sources.append("Google Safe Browsing")

    return {
        "phishtank": phishtank,
        "google_safe_browsing": google_safe_browsing,
        "brand_impersonation": brand_impersonation,
        "confirmed_threat": bool(confirmed_sources),
        "confirmed_sources": confirmed_sources,
        "live_intelligence_available": bool(
            phishtank.get("live_check")
            or google_safe_browsing.get("live_check")
        ),
    }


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


    # --------------------------------------------------------
    # The training script uses:
    #
    # 0 = Phishing
    # 1 = Legitimate
    #
    # Find the corresponding probability safely.
    # --------------------------------------------------------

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


    # --------------------------------------------------------
    # Threat-intelligence enrichment
    # --------------------------------------------------------

    threat_intelligence = check_threat_intelligence(url)

    # A confirmed match from an independent threat-intelligence
    # provider takes precedence over a low ML probability.
    final_risk_score = risk_score
    final_risk_level = risk_level
    final_verdict = verdict

    if threat_intelligence["confirmed_threat"]:
        final_risk_score = 100
        final_risk_level = "HIGH"
        final_verdict = "Known Malicious / Phishing URL"

        for source in threat_intelligence["confirmed_sources"]:
            indicators.append(
                f"URL is confirmed by {source} threat intelligence"
            )

    elif threat_intelligence["brand_impersonation"]:
        brand = threat_intelligence[
            "brand_impersonation"
        ]["brand"]

        indicators.append(
            f"Possible {brand} brand impersonation detected"
        )

        # Brand impersonation is a heuristic, not proof.
        if final_risk_score < 31:
            final_risk_score = 31
            final_risk_level = "MEDIUM"
            final_verdict = (
                "Suspicious URL - Possible Brand Impersonation"
            )

    return {

        # Existing fields retained for frontend compatibility.
        "url": url,

        "risk_score": final_risk_score,

        "risk_level": final_risk_level,

        "verdict": final_verdict,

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
            "Random Forest ML Model + "
            "Threat Intelligence"
        ),

        "security_indicators": indicators,

        "feature_count": len(features),

        # Keep the raw ML result visible for transparency.
        "ml_analysis": {
            "risk_score": risk_score,
            "risk_level": risk_level,
            "verdict": verdict,
            "detection_engine": "Random Forest ML Model",
        },

        "threat_intelligence": threat_intelligence,
    }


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

        "anomaly_score": float(
            round(
                float(anomaly_score),
                4
            )
        ),

        "detection_engine": "Isolation Forest",

        "feature_count": len(features),

        "features_analyzed": ANOMALY_FEATURE_NAMES,
    }


# ============================================================
# DATA BREACH CHECKING - LIVE XPOSEDORNOT API
# ============================================================

def validate_email(email: str) -> bool:

    """
    Basic email format validation.

    This checks the structure of an email address only.
    It does not verify whether the mailbox actually exists.
    """

    email_pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

    return bool(
        re.match(
            email_pattern,
            email
        )
    )


def check_email_breach(email: str):

    """
    Check an email address against the live XposedOrNot
    breach-intelligence API.

    XposedOrNot's public email-check endpoint does not
    require an API key.

    Free-tier limits currently documented by XposedOrNot:
      - 2 requests/second/IP
      - 25 requests/hour/endpoint
      - 100 requests/day/endpoint

    The external API response is normalized into the same
    response structure already used by the React frontend.
    """

    email = email.strip().lower()

    # URL-encode the email safely before putting it into
    # the API path.
    from urllib.parse import quote
    from urllib.request import Request, urlopen
    from urllib.error import HTTPError, URLError

    encoded_email = quote(
        email,
        safe=""
    )

    api_url = (
        "https://api.xposedornot.com/v1/check-email/"
        f"{encoded_email}?details=true"
    )

    try:

        api_request = Request(
            api_url,
            headers={
                "Accept": "application/json",
                "User-Agent": "AI-Cybersecurity-Copilot/1.0"
            },
            method="GET"
        )

        with urlopen(
            api_request,
            timeout=10
        ) as response:

            status_code = response.status

            response_body = response.read().decode(
                "utf-8"
            )

        import json

        data = json.loads(response_body)

        # --------------------------------------------------------
        # LIVE API SUCCESS
        # --------------------------------------------------------

        if (
            status_code == 200
            and data.get("status") == "success"
        ):

            raw_breaches = data.get(
                "breaches",
                []
            )

            # XposedOrNot's documented response currently
            # returns the breach names inside breaches[0].
            if (
                isinstance(raw_breaches, list)
                and len(raw_breaches) > 0
                and isinstance(raw_breaches[0], list)
            ):

                breaches = raw_breaches[0]

            else:

                breaches = []

            breaches = [
                str(breach)
                for breach in breaches
                if breach
            ]

            return {

                "email": email,

                "breach_status": (
                    "COMPROMISED"
                    if breaches
                    else "NO_KNOWN_BREACH"
                ),

                "breaches_found": len(
                    breaches
                ),

                "breaches": breaches,

                "risk_level": (
                    "HIGH"
                    if breaches
                    else "LOW"
                ),

                "verdict": (
                    "Email appears in known breach records"
                    if breaches
                    else "No known breach exposure detected"
                ),

                "detection_engine": (
                    "XposedOrNot Live Breach Intelligence API"
                ),

                "api_source": "XposedOrNot",

                "live_check": True,
            }


        # --------------------------------------------------------
        # NO BREACH FOUND
        # --------------------------------------------------------

        if (
            data.get("Error") == "Not found"
            or data.get("error") == "Not found"
        ):

            return {

                "email": email,

                "breach_status": "NO_KNOWN_BREACH",

                "breaches_found": 0,

                "breaches": [],

                "risk_level": "LOW",

                "verdict": (
                    "No known breach exposure detected"
                ),

                "detection_engine": (
                    "XposedOrNot Live Breach Intelligence API"
                ),

                "api_source": "XposedOrNot",

                "live_check": True,
            }


        # --------------------------------------------------------
        # UNEXPECTED API RESPONSE
        # --------------------------------------------------------

        return {

            "email": email,

            "breach_status": "CHECK_FAILED",

            "breaches_found": 0,

            "breaches": [],

            "risk_level": "UNKNOWN",

            "verdict": (
                "Breach check could not be completed"
            ),

            "detection_engine": (
                "XposedOrNot Live Breach Intelligence API"
            ),

            "api_source": "XposedOrNot",

            "live_check": False,

            "error": (
                "Unexpected response from breach intelligence API"
            ),
        }


    except HTTPError as error:

        # --------------------------------------------------------
        # RATE LIMIT
        # --------------------------------------------------------

        if error.code == 429:

            return {

                "email": email,

                "breach_status": "RATE_LIMITED",

                "breaches_found": 0,

                "breaches": [],

                "risk_level": "UNKNOWN",

                "verdict": (
                    "Breach API rate limit reached. "
                    "Please try again later."
                ),

                "detection_engine": (
                    "XposedOrNot Live Breach Intelligence API"
                ),

                "api_source": "XposedOrNot",

                "live_check": False,

                "error": "HTTP 429 - Rate limit reached",
            }


        return {

            "email": email,

            "breach_status": "CHECK_FAILED",

            "breaches_found": 0,

            "breaches": [],

            "risk_level": "UNKNOWN",

            "verdict": (
                "Breach check service returned an error"
            ),

            "detection_engine": (
                "XposedOrNot Live Breach Intelligence API"
            ),

            "api_source": "XposedOrNot",

            "live_check": False,

            "error": f"XposedOrNot HTTP {error.code}",
        }


    except (URLError, TimeoutError) as error:

        # --------------------------------------------------------
        # NETWORK / TIMEOUT
        # --------------------------------------------------------

        print(
            "XposedOrNot API connection error:",
            error
        )

        return {

            "email": email,

            "breach_status": "SERVICE_UNAVAILABLE",

            "breaches_found": 0,

            "breaches": [],

            "risk_level": "UNKNOWN",

            "verdict": (
                "Breach intelligence service is temporarily unavailable"
            ),

            "detection_engine": (
                "XposedOrNot Live Breach Intelligence API"
            ),

            "api_source": "XposedOrNot",

            "live_check": False,

            "error": (
                "Could not connect to XposedOrNot"
            ),
        }


    except Exception as error:

        # --------------------------------------------------------
        # UNEXPECTED ERROR
        # --------------------------------------------------------

        print(
            "Unexpected XposedOrNot API error:",
            error
        )

        return {

            "email": email,

            "breach_status": "CHECK_FAILED",

            "breaches_found": 0,

            "breaches": [],

            "risk_level": "UNKNOWN",

            "verdict": (
                "An unexpected error occurred during "
                "the breach check"
            ),

            "detection_engine": (
                "XposedOrNot Live Breach Intelligence API"
            ),

            "api_source": "XposedOrNot",

            "live_check": False,

            "error": str(error),
        }


# ============================================================
# ANALYZE URL ENDPOINT
# ============================================================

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
# THREAT INTELLIGENCE ENDPOINT
# ============================================================

@app.post("/check-threat-intelligence")
def check_threat_intelligence_endpoint(
    request: URLRequest
):
    url = request.url.strip()

    if not url:
        return {
            "error": "URL cannot be empty"
        }

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        url
    ):
        url = "https://" + url

    return check_threat_intelligence(url)


# ============================================================
# USER BEHAVIOR ANALYSIS ENDPOINT
# ============================================================

@app.post("/analyze-behavior")
def analyze_behavior_endpoint(
    request: BehaviorRequest
):

    return analyze_user_behavior(request)


# ============================================================
# DATA BREACH CHECK ENDPOINT
# ============================================================

@app.post("/check-breach")
def check_breach_endpoint(
    request: BreachRequest
):

    email = request.email.strip().lower()

    # --------------------------------------------------------
    # Validate email
    # --------------------------------------------------------

    if not email:

        return {
            "error": "Email cannot be empty"
        }

    if not validate_email(email):

        return {
            "error": "Please enter a valid email address"
        }

    # --------------------------------------------------------
    # Perform breach check
    # --------------------------------------------------------

    return check_email_breach(email)