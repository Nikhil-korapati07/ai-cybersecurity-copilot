import json
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

from fastapi.testclient import TestClient

from backend.main import app, phishing_service
from backend.services.threat_intelligence import (
    GoogleSafeBrowsingProvider,
    ThreatIntelligenceService,
    URLhausProvider,
)


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, exception_type, exception, traceback):
        return False

    def read(self):
        return self.payload


class ThreatIntelligenceTests(unittest.TestCase):
    url = "https://example.com"

    def test_google_success_malicious(self):
        provider = GoogleSafeBrowsingProvider("test-key", 1)
        response = FakeResponse({"matches": [{"threatType": "MALWARE"}]})
        with patch("backend.services.threat_intelligence.safe_browsing.urlopen", return_value=response):
            result = provider.check(self.url)

        self.assertEqual(result["status"], "success")
        self.assertTrue(result["is_malicious"])
        self.assertEqual(result["threat_types"], ["MALWARE"])

    def test_google_success_clean(self):
        provider = GoogleSafeBrowsingProvider("test-key", 1)
        with patch(
            "backend.services.threat_intelligence.safe_browsing.urlopen",
            return_value=FakeResponse({}),
        ):
            result = provider.check(self.url)

        self.assertEqual(result["status"], "success")
        self.assertFalse(result["is_malicious"])
        self.assertFalse(result["matched"])

    def test_provider_not_configured(self):
        google = GoogleSafeBrowsingProvider("", 1)
        urlhaus = URLhausProvider("", 1)

        self.assertEqual(google.check(self.url)["status"], "not_configured")
        self.assertEqual(urlhaus.check(self.url)["status"], "not_configured")
        self.assertIsNone(google.check(self.url)["is_malicious"])

    def test_google_timeout(self):
        provider = GoogleSafeBrowsingProvider("test-key", 1)
        with patch(
            "backend.services.threat_intelligence.safe_browsing.urlopen",
            side_effect=TimeoutError,
        ):
            result = provider.check(self.url)

        self.assertEqual(result["status"], "unavailable")
        self.assertIsNone(result["is_malicious"])

    def test_google_http_error(self):
        provider = GoogleSafeBrowsingProvider("test-key", 1)
        error = HTTPError("https://example.com", 429, "rate limited", {}, None)
        with patch(
            "backend.services.threat_intelligence.safe_browsing.urlopen",
            side_effect=error,
        ):
            result = provider.check(self.url)

        self.assertEqual(result["status"], "unavailable")
        self.assertIsNone(result["is_malicious"])

    def test_google_malformed_response(self):
        provider = GoogleSafeBrowsingProvider("test-key", 1)
        with patch(
            "backend.services.threat_intelligence.safe_browsing.urlopen",
            return_value=FakeResponse({"matches": "invalid"}),
        ):
            result = provider.check(self.url)

        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result["is_malicious"])

    def test_urlhaus_success_clean(self):
        provider = URLhausProvider("test-key", 1)
        with patch(
            "backend.services.threat_intelligence.urlhaus.urlopen",
            return_value=FakeResponse({"query_status": "no_results"}),
        ):
            result = provider.check(self.url)

        self.assertEqual(result["status"], "success")
        self.assertFalse(result["is_malicious"])

    def test_urlhaus_online_no_is_clean(self):
        provider = URLhausProvider("test-key", 1)
        response = FakeResponse(
            {
                "query_status": "ok",
                "urlhaus_online": "no",
            }
        )
        with patch(
            "backend.services.threat_intelligence.urlhaus.urlopen",
            return_value=response,
        ):
            result = provider.check(self.url)

        self.assertEqual(result["status"], "success")
        self.assertFalse(result["is_malicious"])
        self.assertFalse(result["matched"])

    def test_urlhaus_success_malicious(self):
        provider = URLhausProvider("test-key", 1)
        response = FakeResponse(
            {
                "query_status": "ok",
                "urlhaus_online": "yes",
                "threat": "malware_download",
                "tags": ["exe"],
            }
        )
        with patch(
            "backend.services.threat_intelligence.urlhaus.urlopen",
            return_value=response,
        ):
            result = provider.check(self.url)

        self.assertEqual(result["status"], "success")
        self.assertTrue(result["is_malicious"])
        self.assertEqual(result["threat_types"], ["exe", "malware_download"])

    def test_urlhaus_malformed_response(self):
        provider = URLhausProvider("test-key", 1)
        with patch(
            "backend.services.threat_intelligence.urlhaus.urlopen",
            return_value=FakeResponse([]),
        ):
            result = provider.check(self.url)

        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result["is_malicious"])

    def test_one_provider_failure_does_not_hide_success(self):
        failing = GoogleSafeBrowsingProvider("test-key", 1)
        succeeding = URLhausProvider("test-key", 1)
        with patch(
            "backend.services.threat_intelligence.safe_browsing.urlopen",
            side_effect=TimeoutError,
        ), patch(
            "backend.services.threat_intelligence.urlhaus.urlopen",
            return_value=FakeResponse({"query_status": "no_results"}),
        ):
            result = ThreatIntelligenceService([failing, succeeding]).check(self.url)

        self.assertEqual(result["status"], "partial")
        self.assertEqual(
            [provider["status"] for provider in result["providers"]],
            ["unavailable", "success"],
        )

    def test_all_providers_unavailable(self):
        google = GoogleSafeBrowsingProvider("test-key", 1)
        urlhaus = URLhausProvider("test-key", 1)
        with patch(
            "backend.services.threat_intelligence.safe_browsing.urlopen",
            side_effect=TimeoutError,
        ), patch(
            "backend.services.threat_intelligence.urlhaus.urlopen",
            side_effect=TimeoutError,
        ):
            result = ThreatIntelligenceService([google, urlhaus]).check(self.url)

        self.assertEqual(result["status"], "unavailable")
        self.assertTrue(all(provider["is_malicious"] is None for provider in result["providers"]))

    def test_local_ml_result_survives_intelligence_failure(self):
        class UnavailableIntelligence:
            def check(self, url):
                return {
                    "status": "unavailable",
                    "providers": [],
                }

        import backend.main as main_module
        original_service = main_module.threat_intelligence_service
        main_module.threat_intelligence_service = UnavailableIntelligence()
        try:
            client = TestClient(app)
            response = client.post("/analyze-url", json={"url": self.url})
        finally:
            main_module.threat_intelligence_service = original_service

        self.assertEqual(response.status_code, 200)
        self.assertIn("local_ml", response.json())
        self.assertEqual(response.json()["threat_intelligence"]["status"], "unavailable")
        self.assertEqual(response.json()["local_ml"]["feature_count"], len(phishing_service.feature_names))

    def test_api_key_is_not_returned(self):
        provider = GoogleSafeBrowsingProvider("secret-key", 1)
        error = HTTPError("https://example.com", 500, "failed", {}, None)
        with patch(
            "backend.services.threat_intelligence.safe_browsing.urlopen",
            side_effect=error,
        ):
            result = provider.check(self.url)

        self.assertNotIn("secret-key", json.dumps(result))


if __name__ == "__main__":
    unittest.main()