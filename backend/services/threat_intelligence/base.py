from abc import ABC, abstractmethod
from datetime import datetime, timezone


class ThreatIntelligenceProvider(ABC):
    provider_name = "unknown"

    def __init__(self, timeout_seconds: float):
        self.timeout_seconds = timeout_seconds

    @property
    @abstractmethod
    def configured(self) -> bool:
        raise NotImplementedError

    @abstractmethod
    def check(self, url: str) -> dict:
        raise NotImplementedError

    def result(
        self,
        status: str,
        *,
        is_malicious=None,
        confidence=None,
        threat_types=None,
        matched=False,
        message="",
        **extra,
    ) -> dict:
        payload = {
            "provider": self.provider_name,
            "status": status,
            "is_malicious": is_malicious,
            "confidence": confidence,
            "threat_types": threat_types or [],
            "matched": matched,
            "message": message,
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
        payload.update(extra)
        return payload