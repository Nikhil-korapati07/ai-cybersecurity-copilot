import json
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.main import app


class FakeResponse:
    status = 200

    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, exception_type, exception, traceback):
        return False

    def read(self):
        return self.payload


class BreachTests(unittest.TestCase):
    def test_invalid_email_returns_standard_422_envelope(self):
        from fastapi.testclient import TestClient

        response = TestClient(app).post(
            "/check-breach",
            json={"email": "not-an-email"},
        )
        self.assertEqual(response.status_code, 422)
        body = response.json()
        self.assertEqual(body["error"]["code"], "VALIDATION_ERROR")
        self.assertIn("message", body["error"])

    def test_check_breach_normalizes_nested_breach_names(self):
        response = FakeResponse(
            {
                "status": "success",
                "email": "saymohammadali@gmail.com",
                "breaches": [["1Win"]],
            }
        )
        with patch("backend.main.urlopen", return_value=response):
            result = TestClient(app).post(
                "/check-breach",
                json={"email": "saymohammadali@gmail.com"},
            )

        self.assertEqual(result.status_code, 200)
        body = result.json()
        self.assertEqual(body["breach_status"], "COMPROMISED")
        self.assertEqual(body["breaches_found"], 1)
        self.assertEqual(body["breaches"], ["1Win"])

    def test_unexpected_upstream_error_is_redacted(self):
        with patch(
            "backend.main.urlopen",
            side_effect=RuntimeError("upstream URL included private credentials"),
        ):
            response = TestClient(app).post(
                "/check-breach",
                json={"email": "user@example.com"},
            )

        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["breach_status"], "CHECK_FAILED")
        self.assertNotIn("private credentials", response.text)


if __name__ == "__main__":
    unittest.main()