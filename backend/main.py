import logging
import re
import asyncio
import uuid
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, urlunsplit
from urllib.request import Request as UrlRequest, urlopen

from fastapi import Depends, FastAPI, Query, Request, WebSocket, WebSocketDisconnect
from starlette.concurrency import run_in_threadpool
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
        DOMAIN_INTEL_ENABLED,
        DOMAIN_INTEL_TIMEOUT_SECONDS,
        PHISHING_MODEL_PATH,
        THREAT_INTELLIGENCE_TIMEOUT_SECONDS,
        URLHAUS_AUTH_KEY,
        LLM_API_KEY,
        LLM_MODEL,
        LLM_BASE_URL,
    )
    from schemas import (
        AuthCredentials,
        BehaviorRequest,
        BreachRequest,
        CopilotAnswer,
        CopilotQuestion,
        DashboardSummary,
        URLRequest,
    )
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
    from services.domain_intelligence import DomainIntelligenceService
    from services.security_events import (
        SecurityEventHub,
        build_activity_event,
        build_security_event,
    )
    from services.security_copilot import (
        RECORD_LIMIT as COPILOT_RECORD_LIMIT,
        answer_question,
        build_dashboard_summary,
        build_recommendations,
    )
    from services.llm_service import LLMService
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
        DOMAIN_INTEL_ENABLED,
        DOMAIN_INTEL_TIMEOUT_SECONDS,
        PHISHING_MODEL_PATH,
        THREAT_INTELLIGENCE_TIMEOUT_SECONDS,
        URLHAUS_AUTH_KEY,
        LLM_API_KEY,
        LLM_MODEL,
        LLM_BASE_URL,
    )
    from .schemas import (
        AuthCredentials,
        BehaviorRequest,
        BreachRequest,
        CopilotAnswer,
        CopilotQuestion,
        DashboardSummary,
        URLRequest,
    )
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
    from .services.domain_intelligence import DomainIntelligenceService
    from .services.security_events import (
        SecurityEventHub,
        build_activity_event,
        build_security_event,
    )
    from .services.security_copilot import (
        RECORD_LIMIT as COPILOT_RECORD_LIMIT,
        answer_question,
        build_dashboard_summary,
        build_recommendations,
    )
    from .services.llm_service import LLMService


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
    allow_methods=["*"],
    allow_headers=["*"],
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
llm_service = LLMService(
    api_key=LLM_API_KEY,
    model=LLM_MODEL,
    base_url=LLM_BASE_URL,
)
security_event_hub = SecurityEventHub()
domain_intelligence_service = DomainIntelligenceService(
    enabled=DOMAIN_INTEL_ENABLED,
    timeout_seconds=DOMAIN_INTEL_TIMEOUT_SECONDS,
)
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


def _analyze_url(normalized_url: str) -> dict:
    local_result = phishing_service.analyze(normalized_url)
    parsed_url = urlsplit(normalized_url)
    safe_url = urlunsplit(
        parsed_url._replace(netloc=parsed_url.netloc.rsplit("@", 1)[-1])
    )
    local_result["url"] = safe_url
    intelligence_result = threat_intelligence_service.check(safe_url)
    domain_intel_result = domain_intelligence_service.analyze(safe_url)
    risk_result = risk_engine.calculate(
        local_result, intelligence_result, domain_intel_result
    )
    response = {
        **local_result,
        "risk_score": risk_result["score"],
        "risk_level": risk_result["level"],
        "local_ml": local_result,
        "threat_intelligence": intelligence_result,
        "domain_intelligence": domain_intel_result,
        "risk": risk_result,
    }
    return response


@app.post("/analyze-url")
async def analyze_url_endpoint(
    request: URLRequest,
    user=Depends(get_optional_current_user),
):
    normalized_url = await run_in_threadpool(
        phishing_service.normalize_url, request.url
    )
    response = await run_in_threadpool(_analyze_url, normalized_url)
    if user is not None:
        user_id = str(user["_id"])
        event = build_security_event(user_id, str(uuid.uuid4()), response)
        is_new_event = await security_event_hub.reserve(event)
        try:
            await run_in_threadpool(
                security_repository.save_analysis,
                user_id,
                response,
                event if is_new_event else None,
            )
        except Exception:
            if is_new_event:
                await security_event_hub.release(event)
            raise
        if is_new_event:
            await security_event_hub.broadcast(event)
    return response


@app.websocket("/ws/security-events")
async def security_events_endpoint(websocket: WebSocket):
    await websocket.accept()
    user_id = None
    try:
        origin = websocket.headers.get("origin")
        if origin not in CORS_ORIGINS:
            await websocket.close(code=4403, reason="Origin not allowed")
            return
        auth_message = await asyncio.wait_for(websocket.receive_json(), timeout=10)
        if not isinstance(auth_message, dict):
            await websocket.close(code=4401, reason="Authentication required")
            return
        token = auth_message.get("token")
        if auth_message.get("type") != "authenticate" or not isinstance(token, str):
            await websocket.close(code=4401, reason="Authentication required")
            return

        try:
            user_id = auth_service.decode_access_token(token)
            user = auth_service.get_user_by_id(user_id)
            user_id = str(user["_id"])
        except (AuthenticationError, UserNotFoundError):
            await websocket.close(code=4401, reason="Authentication failed")
            return
        except DatabaseUnavailableError:
            await websocket.close(code=1011, reason="Authentication service unavailable")
            return

        await security_event_hub.connect(user_id, websocket)
        await websocket.send_json({"type": "ready"})
        while True:
            message = await websocket.receive_json()
            if isinstance(message, dict) and message.get("type") == "ping":
                try:
                    if auth_service.decode_access_token(token) != user_id:
                        raise InvalidTokenError("Token subject changed")
                except AuthenticationError:
                    await websocket.close(code=4401, reason="Authentication expired")
                    break
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    except asyncio.TimeoutError:
        try:
            await websocket.close(code=4401, reason="Authentication timed out")
        except Exception:
            pass
    finally:
        if user_id is not None:
            await security_event_hub.disconnect(user_id, websocket)


@app.post("/auth/register")
def register_endpoint(credentials: AuthCredentials):
    user = auth_service.register(
        credentials.email,
        credentials.password,
        full_name=getattr(credentials, "full_name", None),
    )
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
    risk_level: str | None = Query(default=None, pattern="^(LOW|MEDIUM|HIGH)$"),
    event_type: str | None = Query(default=None, min_length=1, max_length=48),
    record_type: str | None = Query(
        default=None,
        pattern="^(url_analysis|behavior_analysis|breach_check)$",
    ),
    user=Depends(get_current_user),
):
    user_id = str(user["_id"])
    items = security_repository.get_history(
        user_id,
        limit + 1,
        offset,
        risk_level=risk_level,
        event_type=event_type,
        record_type=record_type,
    )
    return {
        "items": items[:limit],
        "limit": limit,
        "offset": offset,
        "has_more": len(items) > limit,
    }


@app.get("/auth/dashboard-summary", response_model=DashboardSummary)
def dashboard_summary_endpoint(user=Depends(get_current_user)):
    records = security_repository.get_recent_records(
        str(user["_id"]), COPILOT_RECORD_LIMIT
    )
    return build_dashboard_summary(records)


@app.post("/auth/copilot", response_model=CopilotAnswer)
def security_copilot_endpoint(
    request: CopilotQuestion,
    user=Depends(get_current_user),
):
    records = security_repository.get_recent_records(
        str(user["_id"]), COPILOT_RECORD_LIMIT
    )
    return answer_question(
        request.question,
        records,
        conversation=request.conversation,
        llm_service=llm_service,
    )


@app.get("/auth/recommendations")
def recommendations_endpoint(user=Depends(get_current_user)):
    records = security_repository.get_recent_records(
        str(user["_id"]), COPILOT_RECORD_LIMIT
    )
    return {"items": build_recommendations(records), "sample_size": len(records)}


@app.post("/analyze-behavior")
async def analyze_behavior_endpoint(
    request: BehaviorRequest,
    user=Depends(get_optional_current_user),
):
    result = await run_in_threadpool(anomaly_service.analyze, request)
    if user is not None:
        user_id = str(user["_id"])
        event = None
        is_new_event = False
        if result.get("is_anomaly"):
            event = build_activity_event(
                user_id=user_id,
                event_id=str(uuid.uuid4()),
                event_type="ANOMALY_DETECTED",
                severity=str(result.get("risk_level", "HIGH")),
                verdict=str(result.get("verdict", "Anomalous behavior detected")),
                subject="User behavior analysis",
                source="isolation_forest",
                reasons=[str(result.get("verdict", "Anomalous behavior detected"))],
            )
            is_new_event = await security_event_hub.reserve(event)
        try:
            await run_in_threadpool(
                security_repository.save_behavior_result,
                user_id,
                result,
                event if is_new_event else None,
            )
        except Exception:
            if event is not None and is_new_event:
                await security_event_hub.release(event)
            raise
        if event is not None and is_new_event:
            await security_event_hub.broadcast(event)
    return result


# ============================================================
# DATA BREACH CHECK ENDPOINT
# ============================================================

def validate_email(email: str) -> bool:
    email_pattern = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"
    return bool(re.match(email_pattern, email))


def check_email_breach(email: str):
    email = email.strip().lower()

    encoded_email = quote(email, safe="")

    api_url = (
        "https://api.xposedornot.com/v1/check-email/"
        f"{encoded_email}?details=true"
    )

    try:
        api_request = UrlRequest(
            api_url,
            headers={
                "Accept": "application/json",
                "User-Agent": "AI-Cybersecurity-Copilot/1.0"
            },
            method="GET"
        )

        with urlopen(api_request, timeout=10) as response:
            status_code = response.status
            response_body = response.read().decode("utf-8")

        import json
        data = json.loads(response_body)

        if status_code == 200 and data.get("status") == "success":
            raw_breaches = data.get("breaches", [])

            if (
                isinstance(raw_breaches, list)
                and len(raw_breaches) > 0
                and isinstance(raw_breaches[0], list)
            ):
                breaches = raw_breaches[0]
            else:
                breaches = []

            breaches = [str(breach) for breach in breaches if breach]

            return {
                "email": email,
                "breach_status": "COMPROMISED" if breaches else "NO_KNOWN_BREACH",
                "breaches_found": len(breaches),
                "breaches": breaches,
                "risk_level": "HIGH" if breaches else "LOW",
                "verdict": (
                    "Email appears in known breach records"
                    if breaches
                    else "No known breach exposure detected"
                ),
                "detection_engine": "XposedOrNot Live Breach Intelligence API",
                "api_source": "XposedOrNot",
                "live_check": True,
            }

        if data.get("Error") == "Not found" or data.get("error") == "Not found":
            return {
                "email": email,
                "breach_status": "NO_KNOWN_BREACH",
                "breaches_found": 0,
                "breaches": [],
                "risk_level": "LOW",
                "verdict": "No known breach exposure detected",
                "detection_engine": "XposedOrNot Live Breach Intelligence API",
                "api_source": "XposedOrNot",
                "live_check": True,
            }

        return {
            "email": email,
            "breach_status": "CHECK_FAILED",
            "breaches_found": 0,
            "breaches": [],
            "risk_level": "UNKNOWN",
            "verdict": "Breach check could not be completed",
            "detection_engine": "XposedOrNot Live Breach Intelligence API",
            "api_source": "XposedOrNot",
            "live_check": False,
            "error": "Unexpected response from breach intelligence API",
        }

    except HTTPError as error:
        if error.code == 429:
            return {
                "email": email,
                "breach_status": "RATE_LIMITED",
                "breaches_found": 0,
                "breaches": [],
                "risk_level": "UNKNOWN",
                "verdict": "Breach API rate limit reached. Please try again later.",
                "detection_engine": "XposedOrNot Live Breach Intelligence API",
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
            "verdict": "Breach check service returned an error",
            "detection_engine": "XposedOrNot Live Breach Intelligence API",
            "api_source": "XposedOrNot",
            "live_check": False,
            "error": f"XposedOrNot HTTP {error.code}",
        }

    except (URLError, TimeoutError):
        return {
            "email": email,
            "breach_status": "SERVICE_UNAVAILABLE",
            "breaches_found": 0,
            "breaches": [],
            "risk_level": "UNKNOWN",
            "verdict": "Breach intelligence service is temporarily unavailable",
            "detection_engine": "XposedOrNot Live Breach Intelligence API",
            "api_source": "XposedOrNot",
            "live_check": False,
            "error": "Could not connect to XposedOrNot",
        }

    except Exception:
        return {
            "email": email,
            "breach_status": "CHECK_FAILED",
            "breaches_found": 0,
            "breaches": [],
            "risk_level": "UNKNOWN",
            "verdict": "An unexpected error occurred during the breach check",
            "detection_engine": "XposedOrNot Live Breach Intelligence API",
            "api_source": "XposedOrNot",
            "live_check": False,
            "error": "Unexpected breach intelligence service error",
        }


@app.post("/check-breach")
async def check_breach_endpoint(
    request: BreachRequest,
    user=Depends(get_optional_current_user),
):
    email = request.email.strip().lower()

    if not email:
        raise InvalidEmailError("Email cannot be empty")

    if not validate_email(email):
        raise InvalidEmailError("Please enter a valid email address")

    result = await run_in_threadpool(check_email_breach, email)
    if user is not None:
        user_id = str(user["_id"])
        event = None
        is_new_event = False
        if result.get("breach_status") == "COMPROMISED":
            local, separator, domain = email.partition("@")
            masked_email = f"{local[:1]}***@{domain}" if separator else "checked email"
            event = build_activity_event(
                user_id=user_id,
                event_id=str(uuid.uuid4()),
                event_type="BREACH_DETECTED",
                severity=str(result.get("risk_level", "HIGH")),
                verdict="COMPROMISED",
                subject=masked_email,
                source="xposedornot",
                reasons=[
                    f"Breach intelligence reported {int(result.get('breaches_found', 0) or 0)} breach record(s)."
                ],
            )
            is_new_event = await security_event_hub.reserve(event)
        try:
            await run_in_threadpool(
                security_repository.save_breach_result,
                user_id,
                result,
                event if is_new_event else None,
            )
        except Exception:
            if event is not None and is_new_event:
                await security_event_hub.release(event)
            raise
        if event is not None and is_new_event:
            await security_event_hub.broadcast(event)
    return result
