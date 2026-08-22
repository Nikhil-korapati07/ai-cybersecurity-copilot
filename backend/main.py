import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

try:
    from config import (
        ANOMALY_MODEL_PATH,
        CORS_ORIGINS,
        GOOGLE_SAFE_BROWSING_API_KEY,
        PHISHING_MODEL_PATH,
        THREAT_INTELLIGENCE_TIMEOUT_SECONDS,
        URLHAUS_AUTH_KEY,
    )
    from schemas import BehaviorRequest, URLRequest
    from services.anomaly_service import (
        AnomalyModelUnavailableError,
        AnomalyService,
    )
    from services.phishing_service import (
        InvalidURLError,
        ModelUnavailableError,
        PhishingService,
    )
    from services.threat_intelligence import (
        GoogleSafeBrowsingProvider,
        ThreatIntelligenceService,
        URLhausProvider,
    )
    from services.risk import UnifiedRiskEngine
except ModuleNotFoundError:
    from .config import (
        ANOMALY_MODEL_PATH,
        CORS_ORIGINS,
        GOOGLE_SAFE_BROWSING_API_KEY,
        PHISHING_MODEL_PATH,
        THREAT_INTELLIGENCE_TIMEOUT_SECONDS,
        URLHAUS_AUTH_KEY,
    )
    from .schemas import BehaviorRequest, URLRequest
    from .services.anomaly_service import (
        AnomalyModelUnavailableError,
        AnomalyService,
    )
    from .services.phishing_service import (
        InvalidURLError,
        ModelUnavailableError,
        PhishingService,
    )
    from .services.threat_intelligence import (
        GoogleSafeBrowsingProvider,
        ThreatIntelligenceService,
        URLhausProvider,
    )
    from .services.risk import UnifiedRiskEngine


logging.basicConfig(level=logging.INFO)
LOGGER = logging.getLogger(__name__)

app = FastAPI(
    title="AI Cybersecurity Copilot API",
    description="Backend API for phishing and user-behavior analysis.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

phishing_service = PhishingService(PHISHING_MODEL_PATH)
anomaly_service = AnomalyService(ANOMALY_MODEL_PATH)
threat_intelligence_service = ThreatIntelligenceService(
    [
        GoogleSafeBrowsingProvider(
            GOOGLE_SAFE_BROWSING_API_KEY,
            THREAT_INTELLIGENCE_TIMEOUT_SECONDS,
        ),
        URLhausProvider(
            URLHAUS_AUTH_KEY,
            THREAT_INTELLIGENCE_TIMEOUT_SECONDS,
        ),
    ]
)
risk_engine = UnifiedRiskEngine()


def error_response(code: str, message: str, status_code: int, details=None):
    payload = {"code": code, "message": message}
    if details is not None:
        payload["details"] = details
    return JSONResponse(status_code=status_code, content={"error": payload})


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    return error_response(
        "INVALID_INPUT",
        "Request validation failed",
        422,
        exc.errors(),
    )


@app.exception_handler(InvalidURLError)
async def invalid_url_exception_handler(request: Request, exc: InvalidURLError):
    return error_response("INVALID_INPUT", str(exc), 422)


@app.exception_handler(ModelUnavailableError)
async def phishing_model_exception_handler(request: Request, exc: ModelUnavailableError):
    return error_response("MODEL_UNAVAILABLE", str(exc), 503)


@app.exception_handler(AnomalyModelUnavailableError)
async def anomaly_model_exception_handler(
    request: Request,
    exc: AnomalyModelUnavailableError,
):
    return error_response("MODEL_UNAVAILABLE", str(exc), 503)


@app.exception_handler(Exception)
async def internal_exception_handler(request: Request, exc: Exception):
    LOGGER.exception(
        "Unhandled backend error for %s %s",
        request.method,
        request.url.path,
    )
    return error_response(
        "INTERNAL_SERVER_ERROR",
        "An unexpected server error occurred",
        500,
    )


@app.get("/")
def root():
    return {
        "message": "AI Cybersecurity Copilot API is running",
        "phishing_model": phishing_service.status,
        "anomaly_model": anomaly_service.status,
    }


@app.get("/health")
def health_check():
    models_loaded = (
        phishing_service.status == "loaded"
        and anomaly_service.status == "loaded"
    )
    return {
        "status": "healthy" if models_loaded else "degraded",
        "api": "running",
        "phishing_model": phishing_service.status,
        "anomaly_model": anomaly_service.status,
    }


@app.post("/analyze-url")
def analyze_url_endpoint(request: URLRequest):
    normalized_url = phishing_service.normalize_url(request.url)
    local_result = phishing_service.analyze(normalized_url)
    intelligence_result = threat_intelligence_service.check(normalized_url)
    risk_result = risk_engine.calculate(local_result, intelligence_result)
    return {
        **local_result,
        "risk_score": risk_result["score"],
        "risk_level": risk_result["level"],
        "local_ml": local_result,
        "threat_intelligence": intelligence_result,
        "risk": risk_result,
    }


@app.post("/analyze-behavior")
def analyze_behavior_endpoint(request: BehaviorRequest):
    return anomaly_service.analyze(request)