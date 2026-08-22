from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class URLRequest(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    url: str = Field(min_length=1, max_length=2048)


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


class RiskResult(BaseModel):
    score: int = Field(ge=0, le=100)
    level: Literal["LOW", "MEDIUM", "HIGH"]
    factors: list[RiskFactor]
    signals: dict[str, RiskSignal]