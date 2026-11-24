import asyncio
import unittest
from unittest.mock import patch

from bson import ObjectId
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import backend.main as main
from backend.services.security_repository import SecurityRepository
from backend.services.security_events import (
    SecurityEventHub,
    build_security_event,
)


class FakeSocket:
    def __init__(self, fail=False):
        self.messages = []
        self.fail = fail

    async def send_json(self, payload):
        if self.fail:
            raise RuntimeError("socket is closed")
        self.messages.append(payload)


class SecurityEventUnitTests(unittest.TestCase):
    def test_event_is_stored_and_returned_with_existing_analysis_history(self):
        class FakeCollection:
            def __init__(self):
                self.document = None

            def insert_one(self, document):
                self.document = document
                return type("InsertResult", (), {"inserted_id": ObjectId()})()

        class FakeDatabase:
            def __init__(self):
                self.records = FakeCollection()

            def collection(self, name):
                self.assertion_name = name
                return self.records

        database = FakeDatabase()
        repository = SecurityRepository(database)
        user_id = str(ObjectId())
        event = {"event_id": "event-1", "user_id": user_id, "risk_score": 70}
        analysis = {
            "url": "https://persist.example/",
            "risk": {
                "score": 70,
                "level": "HIGH",
                "verdict_category": "LIKELY_MALICIOUS",
                "reasons": [],
                "factors": [],
            },
            "local_ml": {},
            "threat_intelligence": {},
            "domain_intelligence": {},
        }

        repository.save_analysis(user_id, analysis, event)
        stored = database.records.document
        self.assertEqual(database.assertion_name, "security_analyses")
        self.assertEqual(stored["security_event"], event)
        serialized = repository._serialize({
            **stored,
            "_id": ObjectId(),
        })
        self.assertEqual(serialized["security_event"], event)

    def test_event_payload_uses_existing_risk_result(self):
        event = build_security_event(
            "user-1",
            "analysis-1",
            {
                "url": "https://paypa1-secure.example/login",
                "risk": {
                    "score": 70,
                    "level": "HIGH",
                    "verdict_category": "LIKELY_MALICIOUS",
                    "reasons": [{"message": "Brand impersonation detected."}],
                },
            },
        )

        self.assertEqual(event["event_id"], "analysis-1")
        self.assertEqual(event["user_id"], "user-1")
        self.assertEqual(event["event_type"], "PHISHING_DETECTED")
        self.assertEqual(event["severity"], "HIGH")
        self.assertEqual(event["risk_score"], 70)
        self.assertEqual(event["domain"], "paypa1-secure.example")
        self.assertEqual(event["reasons"], ["Brand impersonation detected."])
        self.assertNotIn("metadata", event)

    def test_broadcast_is_user_scoped_and_duplicate_events_are_suppressed(self):
        hub = SecurityEventHub()
        user_a = FakeSocket()
        user_b = FakeSocket()
        event = {
            "event_id": "one",
            "user_id": "user-a",
            "event_type": "SUSPICIOUS_SITE",
            "severity": "MEDIUM",
            "risk_score": 35,
            "verdict": "SUSPICIOUS",
            "url": "https://same.example/path",
        }

        async def run():
            await hub.connect("user-a", user_a)
            await hub.connect("user-b", user_b)
            sent = await hub.publish(event)
            duplicate_sent = await hub.publish({**event, "event_id": "two"})
            await hub.disconnect("user-a", user_a)
            counts = (
                await hub.client_count("user-a"),
                await hub.client_count("user-b"),
            )
            return sent, duplicate_sent, counts

        sent, duplicate_sent, counts = asyncio.run(run())
        self.assertEqual(sent, 1)
        self.assertEqual(duplicate_sent, 0)
        self.assertEqual(len(user_a.messages), 1)
        self.assertEqual(user_b.messages, [])
        self.assertNotIn("user_id", user_a.messages[0])
        self.assertEqual(counts, (0, 1))

    def test_reserved_duplicate_event_is_not_persisted_as_an_event(self):
        hub = SecurityEventHub()
        event = {
            "event_id": "first",
            "user_id": "user-a",
            "risk_score": 35,
            "verdict": "SUSPICIOUS",
            "url": "https://repeat.example/",
        }

        async def run():
            first = await hub.reserve(event)
            second = await hub.reserve({**event, "event_id": "second"})
            return first, second

        self.assertEqual(asyncio.run(run()), (True, False))

    def test_failed_socket_is_cleaned_up(self):
        hub = SecurityEventHub()
        socket = FakeSocket(fail=True)
        event = {
            "event_id": "failed",
            "user_id": "user-a",
            "risk_score": 1,
            "verdict": "LOW_RISK",
            "url": "https://cleanup.example/",
        }

        async def run():
            await hub.connect("user-a", socket)
            await hub.publish(event)
            return await hub.client_count("user-a")

        self.assertEqual(asyncio.run(run()), 0)


class SecurityEventWebSocketTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(main.app)
        self.user = {"_id": ObjectId(), "email": "socket-user@example.com"}
        self.original_ti = main.threat_intelligence_service

    def tearDown(self):
        main.threat_intelligence_service = self.original_ti

    def test_invalid_authentication_is_rejected(self):
        with patch.object(
            main.auth_service,
            "decode_access_token",
            side_effect=main.InvalidTokenError("invalid"),
        ):
            with self.client.websocket_connect(
                "/ws/security-events",
                headers={"origin": main.CORS_ORIGINS[0]},
            ) as websocket:
                websocket.send_json({"type": "authenticate", "token": "bad"})
                with self.assertRaises(WebSocketDisconnect) as closed:
                    websocket.receive_json()
        self.assertEqual(closed.exception.code, 4401)

    def test_untrusted_origin_is_rejected(self):
        with self.client.websocket_connect(
            "/ws/security-events",
            headers={"origin": "https://untrusted.example"},
        ) as websocket:
            with self.assertRaises(WebSocketDisconnect) as closed:
                websocket.receive_json()
        self.assertEqual(closed.exception.code, 4403)

    def test_expired_token_is_closed_on_heartbeat(self):
        user_id = str(self.user["_id"])
        with patch.object(
            main.auth_service,
            "decode_access_token",
            side_effect=[user_id, main.TokenExpiredError("expired")],
        ), patch.object(main.auth_service, "get_user_by_id", return_value=self.user):
            with self.client.websocket_connect(
                "/ws/security-events",
                headers={"origin": main.CORS_ORIGINS[0]},
            ) as websocket:
                websocket.send_json({"type": "authenticate", "token": "valid"})
                self.assertEqual(websocket.receive_json(), {"type": "ready"})
                websocket.send_json({"type": "ping"})
                with self.assertRaises(WebSocketDisconnect) as closed:
                    websocket.receive_json()
        self.assertEqual(closed.exception.code, 4401)

    def test_authenticated_analysis_is_persisted_then_broadcast_to_its_user(self):
        user_id = str(self.user["_id"])

        class StubThreatIntelligence:
            @staticmethod
            def check(url):
                return {"status": "not_configured", "providers": []}

        main.threat_intelligence_service = StubThreatIntelligence()
        save_analysis = patch.object(main.security_repository, "save_analysis")
        decode_token = patch.object(
            main.auth_service, "decode_access_token", return_value=user_id
        )
        get_user = patch.object(
            main.auth_service, "get_user_by_id", return_value=self.user
        )
        domain_analysis = patch.object(
            main.domain_intelligence_service,
            "analyze",
            return_value={"status": "disabled"},
        )

        with save_analysis as save_mock, decode_token, get_user, domain_analysis:
            with self.client.websocket_connect(
                "/ws/security-events",
                headers={"origin": main.CORS_ORIGINS[0]},
            ) as websocket:
                websocket.send_json({"type": "authenticate", "token": "valid"})
                self.assertEqual(websocket.receive_json(), {"type": "ready"})

                response = self.client.post(
                    "/analyze-url",
                    json={"url": "https://live-event.example/path"},
                    headers={"Authorization": "Bearer valid"},
                )
                self.assertEqual(response.status_code, 200)
                event = websocket.receive_json()

        save_mock.assert_called_once()
        self.assertEqual(save_mock.call_args.args[0], user_id)
        self.assertEqual(save_mock.call_args.args[1], response.json())
        persisted_event = dict(save_mock.call_args.args[2])
        self.assertEqual(persisted_event.pop("user_id"), user_id)
        self.assertEqual(persisted_event, event)
        self.assertTrue(event["event_id"])
        self.assertEqual(event["domain"], "live-event.example")
        self.assertEqual(event["risk_score"], response.json()["risk"]["score"])
        self.assertEqual(event["verdict"], response.json()["risk"]["verdict_category"])
        self.assertNotIn("user_id", event)

    def test_repeated_analysis_keeps_history_but_only_first_persists_event(self):
        user_id = str(self.user["_id"])
        hub = SecurityEventHub()
        socket = FakeSocket()

        class StubThreatIntelligence:
            @staticmethod
            def check(url):
                return {"status": "not_configured", "providers": []}

        main.threat_intelligence_service = StubThreatIntelligence()
        save_analysis = patch.object(main.security_repository, "save_analysis")
        decode_token = patch.object(
            main.auth_service, "decode_access_token", return_value=user_id
        )
        get_user = patch.object(
            main.auth_service, "get_user_by_id", return_value=self.user
        )
        hub_patch = patch.object(main, "security_event_hub", hub)
        domain_analysis = patch.object(
            main.domain_intelligence_service,
            "analyze",
            return_value={"status": "disabled"},
        )

        with save_analysis as save_mock, decode_token, get_user, hub_patch, domain_analysis:
            asyncio.run(hub.connect(user_id, socket))
            headers = {"Authorization": "Bearer valid"}
            first = self.client.post(
                "/analyze-url",
                json={"url": "https://repeat-event.example/"},
                headers=headers,
            )
            second = self.client.post(
                "/analyze-url",
                json={"url": "https://repeat-event.example/"},
                headers=headers,
            )

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(save_mock.call_count, 2)
        self.assertIsNotNone(save_mock.call_args_list[0].args[2])
        self.assertIsNone(save_mock.call_args_list[1].args[2])
        self.assertEqual(len(socket.messages), 1)
