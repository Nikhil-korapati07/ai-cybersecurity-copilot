import logging

from fastapi import Depends, FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

try:
    from config import (
        ANOMALY_MODEL_PATH,
        CORS_ORIGINS,
        GOOGLE_SAFE_BROWSING_API_KEY,
        JWT_ACCESS_TOKEN_EXPIRE_MINUTES,
        JWT_ALGORITHM,
        JWT_SECRET_KEY,
        MONGODB_DATABASE,
        MONGODB_SERVER_SELECTION_TIMEOUT_MS,
        MONGODB_URI,
        PHISHING_MODEL_PATH,
        THREAT_INTELLIGENCE_TIMEOUT_SECONDS,
        URLHAUS_AUTH_KEY,
    )
    from schemas import AuthCredentials, BehaviorRequest, URLRequest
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
    from database import DatabaseNotConfiguredError, MongoDatabase
    from services.auth import (
        AuthenticationError,
        AuthService,
        DatabaseUnavailableError,
        InvalidEmailError,
        InvalidTokenError,
        TokenExpiredError,
        UserAlreadyExistsError,
        UserNotFoundError,
        WeakPasswordError,
        build_current_user_dependency,
    )
    from services.security_repository import SecurityRepository
except ModuleNotFoundError:
    from .config import (
        ANOMALY_MODEL_PATH,
        CORS_ORIGINS,
        GOOGLE_SAFE_BROWSING_API_KEY,
        JWT_ACCESS_TOKEN_EXPIRE_MINUTES,
        JWT_ALGORITHM,
        JWT_SECRET_KEY,
        MONGODB_DATABASE,
        MONGODB_SERVER_SELECTION_TIMEOUT_MS,
        MONGODB_URI,
        PHISHING_MODEL_PATH,
        THREAT_INTELLIGENCE_TIMEOUT_SECONDS,
        URLHAUS_AUTH_KEY,
    )
    from .schemas import AuthCredentials, BehaviorRequest, URLRequest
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
    from .database import DatabaseNotConfiguredError, MongoDatabase
    from .services.auth import (
        AuthenticationError,
        AuthService,
        DatabaseUnavailableError,
        InvalidEmailError,
        InvalidTokenError,
        TokenExpiredError,
        UserAlreadyExistsError,
        UserNotFoundError,
        WeakPasswordError,
        build_current_user_dependency,
    )
    from .services.security_repository import SecurityRepository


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
database = MongoDatabase(
    MONGODB_URI,
    MONGODB_DATABASE,
    MONGODB_SERVER_SELECTION_TIMEOUT_MS,
)
auth_service = AuthService(
    database,
    JWT_SECRET_KEY,
    JWT_ALGORITHM,
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES,
)
security_repository = SecurityRepository(database)
get_current_user = build_current_user_dependency(auth_service)
get_optional_current_user = build_current_user_dependency(auth_service, optional=True)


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


@app.exception_handler(UserNotFoundError)
async def missing_user_exception_handler(request: Request, exc: UserNotFoundError):
    return error_response("INVALID_TOKEN", "Authentication failed", 401)


@app.exception_handler(AuthenticationError)
async def authentication_exception_handler(request: Request, exc: AuthenticationError):
    code = "AUTHENTICATION_REQUIRED"
    status_code = 401
    if isinstance(exc, TokenExpiredError):
        code = "TOKEN_EXPIRED"
    elif isinstance(exc, InvalidTokenError):
        code = "INVALID_TOKEN"
    return error_response(code, "Authentication failed", status_code)


@app.exception_handler(DatabaseNotConfiguredError)
async def database_not_configured_exception_handler(request: Request, exc: DatabaseNotConfiguredError):
    return error_response("DATABASE_NOT_CONFIGURED", "Database is not configured", 503)


@app.exception_handler(DatabaseUnavailableError)
async def database_unavailable_exception_handler(request: Request, exc: DatabaseUnavailableError):
    return error_response("DATABASE_UNAVAILABLE", "Database is unavailable", 503)


@app.exception_handler(UserAlreadyExistsError)
async def duplicate_user_exception_handler(request: Request, exc: UserAlreadyExistsError):
    return error_response("USER_ALREADY_EXISTS", "A user with that email already exists", 409)


@app.exception_handler(InvalidEmailError)
async def invalid_email_exception_handler(request: Request, exc: InvalidEmailError):
    return error_response("VALIDATION_ERROR", str(exc), 422)


@app.exception_handler(WeakPasswordError)
async def weak_password_exception_handler(request: Request, exc: WeakPasswordError):
    return error_response("VALIDATION_ERROR", str(exc), 422)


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
        "mongodb": database.health_status(),
    }


@app.post("/analyze-url")
def analyze_url_endpoint(
    request: URLRequest,
    user=Depends(get_optional_current_user),
):
    normalized_url = phishing_service.normalize_url(request.url)
    local_result = phishing_service.analyze(normalized_url)
    intelligence_result = threat_intelligence_service.check(normalized_url)
    risk_result = risk_engine.calculate(local_result, intelligence_result)
    response = {
        **local_result,
        "risk_score": risk_result["score"],
        "risk_level": risk_result["level"],
        "local_ml": local_result,
        "threat_intelligence": intelligence_result,
        "risk": risk_result,
    }
    if user is not None:
        security_repository.save_analysis(str(user["_id"]), response)
    return response


@app.post("/auth/register")
def register_endpoint(credentials: AuthCredentials):
    user = auth_service.register(credentials.email, credentials.password)
    return {"user": user}


@app.post("/auth/login")
def login_endpoint(credentials: AuthCredentials):
    user = auth_service.authenticate(credentials.email, credentials.password)
    token = auth_service.create_access_token(user)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": auth_service.safe_user(user),
    }


@app.get("/auth/me")
def current_user_endpoint(user=Depends(get_current_user)):
    return {"user": auth_service.safe_user(user)}


@app.get("/auth/history")
def history_endpoint(
    limit: int = Query(default=20, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=100000),
    user=Depends(get_current_user),
):
    user_id = str(user["_id"])
    return {
        "items": security_repository.get_history(user_id, limit, offset),
        "limit": limit,
        "offset": offset,
    }


@app.post("/analyze-behavior")
def analyze_behavior_endpoint(request: BehaviorRequest):
    return anomaly_service.analyze(request)