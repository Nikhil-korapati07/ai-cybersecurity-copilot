import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from bson import ObjectId
from fastapi.testclient import TestClient

import backend.main as main
from backend.services.security_copilot import (
    answer_question,
    build_dashboard_summary,
    build_recommendations,
)
from backend.services.security_repository import SecurityRepository


def url_record(record_id="url-1", score=70, level="HIGH", verdict="KNOWN_MALICIOUS"):
    return {
        "id": record_id,
        "record_type": "url_analysis",
        "url": "https://known-malicious.example/login",
        "created_at": "2026-09-29T12:00:00+00:00",
        "risk": {
            "score": score,
            "level": level,
            "verdict_category": verdict,
            "reasons": [{"message": "Google Safe Browsing reported a match."}],
        },
    }


class CopilotServiceTests(unittest.TestCase):
    def test_answer_explains_saved_malicious_url_with_source(self):
        response = answer_question("Why was this URL classified as malicious?", [url_record()])
        self.assertIn("KNOWN_MALICIOUS", response["answer"])
        self.assertIn("Google Safe Browsing", response["answer"])
        self.assertEqual(response["sources"][0]["id"], "url-1")
        self.assertEqual(response["unavailable_data"], [])

    def test_unavailable_behavior_and_breach_are_explicit(self):
        behavior = answer_question("Was my login anomalous?", [url_record()])
        breach = answer_question("Was my email found in a breach?", [url_record()])
        self.assertIn("unavailable", behavior["answer"].lower())
        self.assertIn("unavailable", breach["answer"].lower())
        self.assertEqual(len(behavior["unavailable_data"]), 1)
        self.assertEqual(len(breach["unavailable_data"]), 1)

    def test_paraphrased_risk_question_uses_saved_evidence(self):
        response = answer_question("What made my security score so bad?", [url_record()])
        self.assertIn("KNOWN_MALICIOUS", response["answer"])
        self.assertGreater(len(response["sources"]), 0)

    def test_general_cybersecurity_question_is_answered_without_fabricating_user_data(self):
        response = answer_question("What is phishing in simple terms?", [])
        self.assertIn("phishing", response["answer"].lower())
        self.assertNotIn("no matching saved evidence", response["answer"].lower())

    def test_zero_day_question_is_answered_as_general_cybersecurity_knowledge(self):
        response = answer_question("What is a zero-day vulnerability?", [])
        self.assertIn("zero", response["answer"].lower())
        self.assertIn("vulnerability", response["answer"].lower())
        self.assertNotIn("no matching saved evidence", response["answer"].lower())

    def test_ransomware_question_uses_general_security_knowledge(self):
        response = answer_question("What is ransomware?", [])
        self.assertIn("ransomware", response["answer"].lower())
        self.assertNotIn("no matching saved evidence", response["answer"].lower())

    def test_mixed_general_and_user_specific_question_combines_context(self):
        response = answer_question("What is phishing and was the URL I checked malicious?", [url_record()])
        self.assertIn("phishing", response["answer"].lower())
        self.assertIn("known_malicious", response["answer"].lower())

    def test_follow_up_question_resolves_latest_security_context(self):
        record = url_record(record_id="url-2", score=70, level="HIGH", verdict="KNOWN_MALICIOUS")
        response = answer_question(
            "What should I do about it?",
            [record],
            conversation=[
                {"role": "user", "content": "Why is my risk score high?"},
                {"role": "assistant", "content": f"Your latest saved URL analysis for {record['url']} was {record['risk']['verdict_category']} at 70/100."},
            ],
        )
        self.assertIn("avoid", response["answer"].lower())
        self.assertIn(record["url"], response["answer"])

    def test_overall_security_status_uses_recent_history_not_only_latest_url(self):
        low_url = {**url_record(record_id="url-low", score=10, level="LOW", verdict="LOW_RISK"), "url": "https://example.com/low-risk"}
        high_url = url_record(record_id="url-high", score=70, level="HIGH", verdict="KNOWN_MALICIOUS")
        breach = {
            "id": "breach-1",
            "record_type": "breach_check",
            "created_at": "2026-09-29T12:00:00+00:00",
            "breach_result": {"breach_status": "COMPROMISED", "breaches_found": 2, "risk_level": "HIGH"},
        }
        anomaly = {
            "id": "behavior-1",
            "record_type": "behavior_analysis",
            "created_at": "2026-09-29T12:05:00+00:00",
            "behavior_result": {"is_anomaly": True, "risk_level": "HIGH", "verdict": "Anomalous User Behavior Detected", "anomaly_score": -0.71},
        }
        response = answer_question("Am I safe right now?", [low_url, high_url, breach, anomaly])
        self.assertIn("caution", response["answer"].lower())
        self.assertIn("breach", response["answer"].lower())

    def test_behavior_anomaly_results_are_explained_from_saved_evidence(self):
        anomaly = {
            "id": "behavior-2",
            "record_type": "behavior_analysis",
            "created_at": "2026-09-29T12:05:00+00:00",
            "behavior_result": {"is_anomaly": True, "risk_level": "HIGH", "verdict": "Anomalous User Behavior Detected", "anomaly_score": -0.71},
        }
        response = answer_question("Did you detect any unusual behavior?", [anomaly])
        self.assertIn("anomal", response["answer"].lower())
        self.assertIn("-0.71", response["answer"])

    def test_dashboard_summary_counts_only_persisted_records(self):
        behavior = {
            "id": "behavior-1",
            "record_type": "behavior_analysis",
            "behavior_result": {"is_anomaly": True},
            "risk": {"level": "HIGH"},
        }
        summary = build_dashboard_summary([url_record(), behavior])
        self.assertEqual(summary["sample_size"], 2)
        self.assertEqual(summary["url_analyses"], 1)
        self.assertEqual(summary["high_risk_records"], 2)
        self.assertEqual(summary["anomaly_detections"], 1)
        self.assertEqual(summary["latest_url_risk"]["risk"]["score"], 70)

    def test_recommendations_are_evidence_linked_and_severity_bounded(self):
        recommendations = build_recommendations([url_record()])
        self.assertEqual(recommendations[0]["severity"], "HIGH")
        self.assertEqual(recommendations[0]["source"], "url_analysis")
        self.assertIn("Google Safe Browsing", recommendations[0]["why"])

    def test_repository_masks_breach_email_and_does_not_store_behavior_inputs(self):
        class Collection:
            def insert_one(self, document):
                self.document = document
                return type("Result", (), {"inserted_id": ObjectId()})()

        class Database:
            def __init__(self):
                self.collection_value = Collection()

            def collection(self, name):
                self.name = name
                return self.collection_value

        database = Database()
        repository = SecurityRepository(database)
        user_id = str(ObjectId())
        repository.save_breach_result(
            user_id,
            {
                "email": "sensitive.person@example.invalid",
                "breach_status": "COMPROMISED",
                "breaches_found": 2,
                "risk_level": "HIGH",
                "live_check": True,
            },
        )
        breach_doc = database.collection_value.document
        self.assertEqual(database.name, "security_analyses")
        self.assertNotIn("sensitive.person@example.invalid", str(breach_doc))
        self.assertEqual(breach_doc["breach_result"]["email_masked"], "s***@example.invalid")

        repository.save_behavior_result(
            user_id,
            {
                "is_anomaly": True,
                "risk_level": "HIGH",
                "verdict": "Anomalous behavior",
                "anomaly_score": -0.4,
                "feature_count": 9,
            },
        )
        behavior_doc = database.collection_value.document
        self.assertNotIn("login_hour", behavior_doc)
        self.assertIn("behavior_result", behavior_doc)


class CopilotApiTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(main.app)
        self.user_id = str(ObjectId())
        self.original_secret = main.auth_service.jwt_secret
        main.auth_service.jwt_secret = "copilot-test-secret-at-least-32-bytes"
        self.token = main.auth_service.create_access_token({"_id": ObjectId(self.user_id)})

    def tearDown(self):
        main.auth_service.jwt_secret = self.original_secret

    def test_copilot_requires_authentication(self):
        response = self.client.post("/auth/copilot", json={"question": "What is my risk?"})
        self.assertEqual(response.status_code, 401)

    def test_copilot_uses_only_current_user_records(self):
        records = [url_record()]
        get_records = patch.object(
            main.security_repository,
            "get_recent_records",
            return_value=records,
        )
        get_user = patch.object(
            main.auth_service,
            "get_user_by_id",
            return_value={"_id": ObjectId(self.user_id), "email": "private@example.invalid"},
        )
        with get_records as records_mock, get_user:
            response = self.client.post(
                "/auth/copilot",
                json={"question": "Why was this URL classified as malicious?"},
                headers={"Authorization": f"Bearer {self.token}"},
            )
        self.assertEqual(response.status_code, 200)
        self.assertIn("KNOWN_MALICIOUS", response.json()["answer"])
        records_mock.assert_called_once_with(self.user_id, 100)


if __name__ == "__main__":
    unittest.main()