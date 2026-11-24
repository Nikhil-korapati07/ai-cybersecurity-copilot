from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class URLRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    url: str = Field(min_length=1, max_length=2048)


class BreachRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    email: str = Field(min_length=1, max_length=254)


class BehaviorRequest(BaseModel):
    login_hour: float = Field(ge=0, le=23)
    login_frequency: float = Field(ge=0, le=10000)
    failed_login_attempts: float = Field(ge=0, le=10000)
    session_duration_minutes: float = Field(ge=0, le=100000)
    resources_accessed: float = Field(ge=0, le=100000)
    data_transfer_mb: float = Field(ge=0, le=1000000)
    request_frequency: float = Field(ge=0, le=1000000)
    new_device: Literal[0, 1]
    new_location: Literal[0, 1]


class RiskFactor(BaseModel):
    source: str
    type: str
    severity: Literal["low", "medium", "high"]
    contribution: int = Field(ge=0, le=100)
    message: str


class RiskSignal(BaseModel):
    available: bool
    contribution: int = Field(ge=0, le=100)
    classification: str | None = None
    status: str | None = None
    matched: bool | None = None


VerdictCategory = Literal[
    "KNOWN_MALICIOUS",
    "LIKELY_MALICIOUS",
    "SUSPICIOUS",
    "LOW_RISK",
    "NO_KNOWN_THREAT",
]


class ReasonEntry(BaseModel):
    source: str
    signal: str
    severity: Literal["HIGH", "MEDIUM", "LOW"]
    message: str


class RiskResult(BaseModel):
    score: int = Field(ge=0, le=100)
    level: Literal["LOW", "MEDIUM", "HIGH"]
    verdict_category: VerdictCategory = "NO_KNOWN_THREAT"
    reasons: list[ReasonEntry] = []
    factors: list[RiskFactor]
    signals: dict[str, RiskSignal]


class AuthCredentials(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=1024)
    full_name: str | None = Field(default=None, min_length=1, max_length=120)


class UserResponse(BaseModel):
    id: str
    email: str
    full_name: str | None = None
    created_at: str


class AuthResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"]
    user: UserResponse


class HistoryResponse(BaseModel):
    items: list[dict]
    limit: int
    offset: int


class CopilotQuestion(BaseModel):
    question: str = Field(min_length=2, max_length=500)
    conversation: list[dict] = Field(default_factory=list)


class CopilotAnswer(BaseModel):
    answer: str
    sources: list[dict]
    unavailable_data: list[str]
    recommendations: list[dict]
    intent: str | None = None
    grounded: bool = True


class DashboardSummary(BaseModel):
    sample_size: int
    truncated: bool
    url_analyses: int
    high_risk_records: int
    recent_threats: list[dict]
    latest_url_risk: dict | None = None
    latest_breach_status: dict | None = None
    anomaly_detections: int
    trend: list[dict]


class DomainIntelEvidence(BaseModel):
    """Additive optional evidence block attached to /analyze-url.

    Presence of this model documents the new optional
    'domain_intelligence' response key. The endpoint intentionally has
    no strict response_model so existing clients are unaffected.
    """
    status: Literal["success", "partial", "unavailable", "disabled"]
    registrable_domain: str | None = None
    brand_impersonation: dict | None = None
    dns_liveness: dict | None = None
    domain_age: dict | None = None
