import re
from datetime import datetime, timezone

from bson import ObjectId
from pymongo.errors import PyMongoError

from .auth.auth_service import DatabaseUnavailableError


def _normalize_api_timestamp(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    if isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        if text and not re.search(r"[+-]\d{2}:\d{2}$", text):
            # Historical records may have been stored without timezone information.
            # Preserve the instant and mark the value as UTC instead of shifting it.
            text = f"{text}+00:00"
        return text
    return str(value)


class SecurityRepository:
    def __init__(self, database):
        self.database = database

    def save_analysis(
        self,
        user_id: str,
        analysis: dict,
        security_event: dict | None = None,
    ) -> str:
        document = {
            "user_id": ObjectId(user_id),
            "record_type": "url_analysis",
            "url": analysis["url"],
            "created_at": datetime.now(timezone.utc),
            "risk": {
                "score": analysis["risk"]["score"],
                "level": analysis["risk"]["level"],
                "verdict_category": analysis["risk"].get("verdict_category"),
                "reasons": analysis["risk"].get("reasons", []),
            },
            "local_ml": analysis["local_ml"],
            "threat_intelligence": analysis["threat_intelligence"],
            "domain_intelligence": analysis.get("domain_intelligence"),
            "risk_factors": analysis["risk"]["factors"],
        }
        if security_event is not None:
            document["security_event"] = security_event
        try:
            result = self.database.collection("security_analyses").insert_one(document)
        except PyMongoError as error:
            raise DatabaseUnavailableError("Database is unavailable") from error
        return str(result.inserted_id)

    def save_behavior_result(
        self,
        user_id: str,
        result: dict,
        security_event: dict | None = None,
    ) -> str:
        document = {
            "user_id": ObjectId(user_id),
            "record_type": "behavior_analysis",
            "created_at": datetime.now(timezone.utc),
            "risk": {
                "score": None,
                "level": result.get("risk_level", "UNKNOWN"),
                "verdict_category": None,
                "reasons": [result.get("verdict", "Behavior analyzed")],
            },
            "behavior_result": {
                "is_anomaly": bool(result.get("is_anomaly")),
                "risk_level": result.get("risk_level"),
                "verdict": result.get("verdict"),
                "anomaly_score": result.get("anomaly_score"),
                "feature_count": result.get("feature_count"),
            },
        }
        if security_event is not None:
            document["security_event"] = security_event
        return self._insert_activity(document)

    def save_breach_result(
        self,
        user_id: str,
        result: dict,
        security_event: dict | None = None,
    ) -> str:
        email = str(result.get("email") or "")
        local, separator, domain = email.partition("@")
        masked_email = (
            f"{local[:1]}***@{domain}"
            if separator and local and domain
            else None
        )
        breach_status = str(result.get("breach_status", "UNKNOWN"))
        risk_level = str(result.get("risk_level", "UNKNOWN"))
        document = {
            "user_id": ObjectId(user_id),
            "record_type": "breach_check",
            "created_at": datetime.now(timezone.utc),
            "risk": {
                "score": None,
                "level": risk_level,
                "verdict_category": None,
                "reasons": [str(result.get("verdict", "Breach check completed"))],
            },
            "breach_result": {
                "email_masked": masked_email,
                "breach_status": breach_status,
                "breaches_found": int(result.get("breaches_found", 0) or 0),
                "risk_level": risk_level,
                "live_check": bool(result.get("live_check")),
            },
        }
        if security_event is not None:
            document["security_event"] = security_event
        return self._insert_activity(document)

    def _insert_activity(self, document: dict) -> str:
        try:
            result = self.database.collection("security_analyses").insert_one(document)
        except PyMongoError as error:
            raise DatabaseUnavailableError("Database is unavailable") from error
        return str(result.inserted_id)

    def get_history(
        self,
        user_id: str,
        limit: int,
        offset: int,
        risk_level: str | None = None,
        event_type: str | None = None,
        record_type: str | None = None,
    ) -> list[dict]:
        query = {"user_id": ObjectId(user_id)}
        if risk_level:
            query["risk.level"] = risk_level
        if event_type:
            query["security_event.event_type"] = event_type
        if record_type:
            query["record_type"] = (
                {"$in": [record_type, None]}
                if record_type == "url_analysis"
                else record_type
            )
        try:
            cursor = (
                self.database.collection("security_analyses")
                .find(query)
                .sort("created_at", -1)
                .skip(offset)
                .limit(limit)
            )
            return [self._serialize(document) for document in cursor]
        except PyMongoError as error:
            raise DatabaseUnavailableError("Database is unavailable") from error

    def get_recent_records(self, user_id: str, limit: int = 100) -> list[dict]:
        try:
            cursor = (
                self.database.collection("security_analyses")
                .find({"user_id": ObjectId(user_id)})
                .sort("created_at", -1)
                .limit(limit)
            )
            return [self._serialize(document) for document in cursor]
        except PyMongoError as error:
            raise DatabaseUnavailableError("Database is unavailable") from error

    @staticmethod
    def _serialize(document: dict) -> dict:
        return {
            "id": str(document["_id"]),
            "user_id": str(document["user_id"]),
            "url": document.get("url"),
            "created_at": _normalize_api_timestamp(document.get("created_at")),
            "risk": document.get("risk", {}),
            "local_ml": document.get("local_ml", {}),
            "threat_intelligence": document.get("threat_intelligence", {}),
            "domain_intelligence": document.get("domain_intelligence"),
            "risk_factors": document.get("risk_factors", []),
            "security_event": document.get("security_event"),
            "record_type": document.get("record_type", "url_analysis"),
            "behavior_result": document.get("behavior_result"),
            "breach_result": document.get("breach_result"),
        }
