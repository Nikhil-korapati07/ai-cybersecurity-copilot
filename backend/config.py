import os
from pathlib import Path

from dotenv import load_dotenv


BACKEND_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BACKEND_DIR.parent
load_dotenv(PROJECT_ROOT / ".env")


def _configured_origins() -> list[str]:
    value = os.getenv(
        "CORS_ORIGINS",
        "http://localhost:5173,http://127.0.0.1:5173",
    )
    return [origin.strip() for origin in value.split(",") if origin.strip()]


CORS_ORIGINS = _configured_origins()
PHISHING_MODEL_PATH = PROJECT_ROOT / "ml" / "phishing_model.joblib"
ANOMALY_MODEL_PATH = PROJECT_ROOT / "ml" / "anomaly_model.joblib"
GOOGLE_SAFE_BROWSING_API_KEY = os.getenv(
    "GOOGLE_SAFE_BROWSING_API_KEY",
    "",
).strip()
URLHAUS_AUTH_KEY = os.getenv("URLHAUS_AUTH_KEY", "").strip()
THREAT_INTELLIGENCE_TIMEOUT_SECONDS = float(
    os.getenv("THREAT_INTELLIGENCE_TIMEOUT_SECONDS", "5")
)