from datetime import datetime, timezone

from bson import ObjectId
from pymongo.errors import PyMongoError

from .auth.auth_service import DatabaseUnavailableError


class SecurityRepository:
    def __init__(self, database):
        self.database = database

    def save_analysis(self, user_id: str, analysis: dict) -> str:
        document = {
            "user_id": ObjectId(user_id),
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
        try:
            result = self.database.collection("security_analyses").insert_one(document)
        except PyMongoError as error:
            raise DatabaseUnavailableError("Database is unavailable") from error
        return str(result.inserted_id)

    def get_history(self, user_id: str, limit: int, offset: int) -> list[dict]:
        try:
            cursor = (
                self.database.collection("security_analyses")
                .find({"user_id": ObjectId(user_id)})
                .sort("created_at", -1)
                .skip(offset)
                .limit(limit)
            )
            return [self._serialize(document) for document in cursor]
        except PyMongoError as error:
            raise DatabaseUnavailableError("Database is unavailable") from error

    @staticmethod
    def _serialize(document: dict) -> dict:
        created_at = document.get("created_at")
        if isinstance(created_at, datetime):
            created_at = created_at.astimezone(timezone.utc).isoformat()
        return {
            "id": str(document["_id"]),
            "user_id": str(document["user_id"]),
            "url": document["url"],
            "created_at": str(created_at),
            "risk": document.get("risk", {}),
            "local_ml": document.get("local_ml", {}),
            "threat_intelligence": document.get("threat_intelligence", {}),
            "domain_intelligence": document.get("domain_intelligence"),
            "risk_factors": document.get("risk_factors", []),
        }
