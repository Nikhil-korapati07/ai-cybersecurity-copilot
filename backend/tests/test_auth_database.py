import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import jwt
from bson import ObjectId
from fastapi.testclient import TestClient
from pymongo.errors import ServerSelectionTimeoutError

import backend.main as main
from backend.database import DatabaseNotConfiguredError, MongoDatabase


class InsertResult:
    def __init__(self, inserted_id):
        self.inserted_id = inserted_id


class FakeCursor:
    def __init__(self, documents):
        self.documents = documents

    def sort(self, field, direction):
        self.documents.sort(key=lambda item: item[field], reverse=direction < 0)
        return self

    def skip(self, amount):
        self.documents = self.documents[amount:]
        return self

    def limit(self, amount):
        self.documents = self.documents[:amount]
        return self

    def __iter__(self):
        return iter(self.documents)


class FakeCollection:
    def __init__(self):
        self.documents = []

    def insert_one(self, document):
        if any(
            item.get("email") == document.get("email")
            for item in self.documents
        ):
            from pymongo.errors import DuplicateKeyError

            raise DuplicateKeyError("duplicate email")
        stored = dict(document)
        stored["_id"] = ObjectId()
        self.documents.append(stored)
        return InsertResult(stored["_id"])

    def find_one(self, query):
        return next(
            (
                document
                for document in self.documents
                if all(document.get(key) == value for key, value in query.items())
            ),
            None,
        )

    def find(self, query):
        return FakeCursor(
            [
                dict(document)
                for document in self.documents
                if all(document.get(key) == value for key, value in query.items())
            ]
        )


class FakeDatabase:
    def __init__(self):
        self.collections = {
            "users": FakeCollection(),
            "security_analyses": FakeCollection(),
        }
        self.status = "connected"

    def collection(self, name):
        return self.collections[name]

    def health_status(self):
        return self.status


class UnavailableDatabase:
    status = "unavailable"

    def collection(self, name):
        raise RuntimeError("database is unavailable")

    def health_status(self):
        return self.status


class StubThreatIntelligence:
    def check(self, url):
        return {"status": "not_configured", "providers": []}


class AuthDatabaseTests(unittest.TestCase):
    def setUp(self):
        self.original_database = main.database
        self.original_auth_database = main.auth_service.database
        self.original_repository_database = main.security_repository.database
        self.original_secret = main.auth_service.jwt_secret
        self.original_threat_intelligence = main.threat_intelligence_service

        self.database = FakeDatabase()
        main.database = self.database
        main.auth_service.database = self.database
        main.security_repository.database = self.database
        main.auth_service.jwt_secret = "test-secret-key-with-at-least-32-bytes"
        main.auth_service.algorithm = "HS256"
        main.auth_service.expires_minutes = 60
        main.threat_intelligence_service = StubThreatIntelligence()
        self.client = TestClient(main.app)

    def tearDown(self):
        main.database = self.original_database
        main.auth_service.database = self.original_auth_database
        main.security_repository.database = self.original_repository_database
        main.auth_service.jwt_secret = self.original_secret
        main.threat_intelligence_service = self.original_threat_intelligence

    def register(self, email, password="strong-password"):
        return self.client.post(
            "/auth/register",
            json={"email": email, "password": password},
        )

    def login(self, email, password="strong-password"):
        return self.client.post(
            "/auth/login",
            json={"email": email, "password": password},
        )

    def token_for(self, email):
        return self.login(email).json()["access_token"]

    def test_registration_hashes_password(self):
        response = self.register(" User@example.com ")
        self.assertEqual(response.status_code, 200)
        user = self.database.collections["users"].documents[0]
        self.assertEqual(user["email"], "user@example.com")
        self.assertNotEqual(user["password_hash"], "strong-password")
        self.assertNotIn("password_hash", response.json()["user"])
        self.assertNotIn("password", response.json()["user"])

    def test_duplicate_registration(self):
        self.register("user@example.com")
        response = self.register("USER@example.com")
        self.assertEqual(response.status_code, 409)
        self.assertEqual(response.json()["error"]["code"], "USER_ALREADY_EXISTS")

    def test_invalid_email_and_weak_password(self):
        invalid_email = self.register("not-an-email")
        weak_password = self.register("user@example.com", "short")
        self.assertEqual(invalid_email.status_code, 422)
        self.assertEqual(weak_password.status_code, 422)
        self.assertNotIn("short", weak_password.text)

    def test_login_success_and_invalid_credentials_are_generic(self):
        self.register("user@example.com")
        success = self.login("USER@example.com")
        wrong_password = self.login("user@example.com", "wrong-password")
        unknown_email = self.login("unknown@example.com")
        self.assertEqual(success.status_code, 200)
        self.assertTrue(success.json()["access_token"])
        self.assertEqual(wrong_password.status_code, 401)
        self.assertEqual(unknown_email.status_code, 401)
        self.assertEqual(wrong_password.json(), unknown_email.json())
        self.assertEqual(wrong_password.json()["error"]["code"], "AUTHENTICATION_REQUIRED")

    def test_expired_invalid_missing_and_malformed_tokens(self):
        self.register("user@example.com")
        expired = jwt.encode(
            {
                "sub": str(ObjectId()),
                "exp": datetime.now(timezone.utc) - timedelta(minutes=1),
            },
            "test-secret-key-with-at-least-32-bytes",
            algorithm="HS256",
        )
        expired_response = self.client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {expired}"},
        )
        invalid_response = self.client.get(
            "/auth/me",
            headers={"Authorization": "Bearer invalid"},
        )
        missing_response = self.client.get("/auth/me")
        malformed_response = self.client.get(
            "/auth/me",
            headers={"Authorization": "Basic token"},
        )
        self.assertEqual(expired_response.json()["error"]["code"], "TOKEN_EXPIRED")
        self.assertEqual(invalid_response.json()["error"]["code"], "INVALID_TOKEN")
        self.assertEqual(missing_response.json()["error"]["code"], "AUTHENTICATION_REQUIRED")
        self.assertEqual(malformed_response.json()["error"]["code"], "AUTHENTICATION_REQUIRED")

    def test_token_for_nonexistent_user_is_invalid(self):
        token = jwt.encode(
            {"sub": str(ObjectId()), "exp": datetime.now(timezone.utc) + timedelta(minutes=5)},
            "test-secret-key-with-at-least-32-bytes",
            algorithm="HS256",
        )
        response = self.client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.json()["error"]["code"], "INVALID_TOKEN")

    def test_current_user_is_safe(self):
        self.register("user@example.com")
        response = self.client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {self.token_for('user@example.com')}"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["user"]["email"], "user@example.com")
        self.assertNotIn("password_hash", response.text)

    def test_authenticated_analysis_persists_and_anonymous_does_not(self):
        anonymous = self.client.post("/analyze-url", json={"url": "example.com"})
        self.assertEqual(anonymous.status_code, 200)
        self.assertEqual(len(self.database.collections["security_analyses"].documents), 0)

        self.register("user@example.com")
        authenticated = self.client.post(
            "/analyze-url",
            json={"url": "example.com"},
            headers={"Authorization": f"Bearer {self.token_for('user@example.com')}"},
        )
        self.assertEqual(authenticated.status_code, 200)
        records = self.database.collections["security_analyses"].documents
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["url"], "https://example.com")
        self.assertIn("risk", records[0])
        self.assertNotIn("password", records[0])
        self.assertNotIn("password_hash", records[0])

    def test_authenticated_analysis_persistence_failure(self):
        self.register("user@example.com")
        token = self.token_for("user@example.com")
        unavailable_database = MongoDatabase(
            "mongodb://unreachable",
            "cyber_copilot",
            100,
        )
        original_repository_database = main.security_repository.database
        main.security_repository.database = unavailable_database
        try:
            with patch(
                "backend.database.mongodb.MongoClient",
                side_effect=ServerSelectionTimeoutError("connection failed"),
            ):
                response = self.client.post(
                    "/analyze-url",
                    json={"url": "example.com"},
                    headers={"Authorization": f"Bearer {token}"},
                )
        finally:
            main.security_repository.database = original_repository_database

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["error"]["code"], "DATABASE_UNAVAILABLE")

    def test_user_history_is_isolated_and_user_id_query_is_ignored(self):
        self.register("a@example.com")
        token_a = self.token_for("a@example.com")
        self.client.post(
            "/analyze-url",
            json={"url": "example.com"},
            headers={"Authorization": f"Bearer {token_a}"},
        )
        self.register("b@example.com")
        token_b = self.token_for("b@example.com")

        history_a = self.client.get(
            "/auth/history",
            headers={"Authorization": f"Bearer {token_a}"},
        )
        history_b = self.client.get(
            "/auth/history?user_id=ignored",
            headers={"Authorization": f"Bearer {token_b}"},
        )
        self.assertEqual(history_a.status_code, 200)
        self.assertEqual(len(history_a.json()["items"]), 1)
        self.assertEqual(history_b.status_code, 200)
        self.assertEqual(history_b.json()["items"], [])

    def test_history_pagination_and_newest_first(self):
        self.register("user@example.com")
        user_id = ObjectId(self.client.get(
            "/auth/me",
            headers={"Authorization": f"Bearer {self.token_for('user@example.com')}"},
        ).json()["user"]["id"])
        collection = self.database.collections["security_analyses"]
        for index in range(3):
            collection.documents.append(
                {
                    "_id": ObjectId(),
                    "user_id": user_id,
                    "url": f"https://example{index}.com",
                    "created_at": datetime(2026, 1, index + 1, tzinfo=timezone.utc),
                    "risk": {"score": index, "level": "LOW"},
                }
            )
        response = self.client.get(
            "/auth/history?limit=2&offset=1",
            headers={"Authorization": f"Bearer {self.token_for('user@example.com')}"},
        )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(response.json()["items"]), 2)
        self.assertEqual(response.json()["items"][0]["url"], "https://example1.com")
        self.assertEqual(response.json()["items"][1]["url"], "https://example0.com")

    def test_database_unavailable_does_not_block_anonymous_analysis(self):
        unavailable = UnavailableDatabase()
        main.database = unavailable
        main.auth_service.database = unavailable
        main.security_repository.database = unavailable
        anonymous = self.client.post("/analyze-url", json={"url": "example.com"})
        register = self.register("user@example.com")
        self.assertEqual(anonymous.status_code, 200)
        self.assertEqual(register.status_code, 503)
        self.assertEqual(register.json()["error"]["code"], "DATABASE_UNAVAILABLE")
        self.assertEqual(self.client.get("/health").json()["mongodb"], "unavailable")

    def test_database_not_configured_is_reported(self):
        from backend.database import MongoDatabase

        database = MongoDatabase("", "cyber_copilot", 100)
        main.database = database
        main.auth_service.database = database
        main.security_repository.database = database
        response = self.register("user@example.com")
        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.json()["error"]["code"], "DATABASE_NOT_CONFIGURED")
        self.assertEqual(self.client.get("/health").json()["mongodb"], "not_configured")


if __name__ == "__main__":
    unittest.main()