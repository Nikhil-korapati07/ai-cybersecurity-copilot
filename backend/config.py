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
LLM_API_KEY = os.getenv("LLM_API_KEY", "").strip()
LLM_MODEL = os.getenv("LLM_MODEL", "gpt-4o-mini").strip() or "gpt-4o-mini"
LLM_BASE_URL = os.getenv("LLM_BASE_URL", "https://api.openai.com/v1").strip() or "https://api.openai.com/v1"
THREAT_INTELLIGENCE_TIMEOUT_SECONDS = float(
    os.getenv("THREAT_INTELLIGENCE_TIMEOUT_SECONDS", "5")
)
MONGODB_URI = os.getenv("MONGODB_URI", "").strip()
MONGODB_DATABASE = os.getenv("MONGODB_DATABASE", "cyber_copilot").strip()
MONGODB_SERVER_SELECTION_TIMEOUT_MS = int(
    os.getenv("MONGODB_SERVER_SELECTION_TIMEOUT_MS", "1500")
)
JWT_SECRET_KEY = os.getenv("JWT_SECRET_KEY", "").strip()
JWT_ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256").strip()
JWT_ACCESS_TOKEN_EXPIRE_MINUTES = int(
    os.getenv("JWT_ACCESS_TOKEN_EXPIRE_MINUTES", "60")
)

# Phase 3 - domain intelligence layer (safe default: enabled).
DOMAIN_INTEL_ENABLED = os.getenv(
    "DOMAIN_INTEL_ENABLED", "true"
).strip().lower() in {"1", "true", "yes", "on"}
DOMAIN_INTEL_TIMEOUT_SECONDS = float(
    os.getenv("DOMAIN_INTEL_TIMEOUT_SECONDS", "2")
)
