"""
Phase 2 - URLhaus TLS / provider behavior tests.

Covers the Phase-2 fix: the provider must build an SSL context that
keeps verification fully ON while trusting both the OS store and the
Mozilla/certifi bundle, and must pass that context to urlopen.
Failure paths (TLS failure, timeout, rate limit, bad payload) must
degrade gracefully without leaking the auth key.
"""

import json
import os
import ssl
import unittest
from unittest.mock import patch

from backend.services.threat_intelligence.urlhaus import (
    URLhausProvider,
)


class FakeResponse:
    def __init__(self, payload):
        self.payload = json.dumps(payload).encode("utf-8")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self):
        return self.payload


class SslContextTests(unittest.TestCase):
    def test_context_keeps_verification_fully_on(self):
        ctx = URLhausProvider._build_ssl_context()
        self.assertIsInstance(ctx, ssl.SSLContext)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(ctx.check_hostname)

    def test_context_trusts_certifi_bundle(self):
        try:
            import certifi
        except ImportError:
            self.skipTest("certifi not installed")
        ctx = URLhausProvider._build_ssl_context()
        # get_ca_certs() subjects are nested RDN tuples; stringify them.
        subjects = [
            str(entry.get("subject")) for entry in ctx.get_ca_certs()
        ]
        # SwissSign Gold CA - G2 ships in the Mozilla bundle and anchors
        # the abuse.ch chain.
        swisssign_present = any("SwissSign" in s for s in subjects)
        self.assertTrue(
            swisssign_present,
            "certifi anchors missing from provider SSL context",
        )


class ProviderBehaviorTests(unittest.TestCase):
    def setUp(self):
        self.provider = URLhausProvider("test-key", 1)
        self.url = "https://example.org"

    def test_urlopen_receives_provider_ssl_context(self):
        captured = {}

        def fake_urlopen(request, timeout=None, context=None, **kw):
            captured["context"] = context
            return FakeResponse({"query_status": "no_results"})

        with patch(
            "backend.services.threat_intelligence.urlhaus.urlopen",
            side_effect=fake_urlopen,
        ):
            result = self.provider.check(self.url)

        self.assertIs(captured["context"], self.provider.ssl_context)
        self.assertEqual(result["status"], "success")
        self.assertFalse(result["is_malicious"])

    def test_tls_failure_degrades_to_unavailable(self):
        error = ssl.SSLCertVerificationError(
            "certificate verify failed: unable to get local issuer"
        )
        with patch(
            "backend.services.threat_intelligence.urlhaus.urlopen",
            side_effect=error,
        ):
            result = self.provider.check(self.url)
        self.assertEqual(result["status"], "unavailable")
        self.assertIsNone(result["is_malicious"])
        self.assertNotIn("test-key", json.dumps(result))

    def test_timeout_degrades_to_unavailable(self):
        with patch(
            "backend.services.threat_intelligence.urlhaus.urlopen",
            side_effect=TimeoutError,
        ):
            result = self.provider.check(self.url)
        self.assertEqual(result["status"], "unavailable")

    def test_rate_limit_maps_to_unavailable(self):
        from urllib.error import HTTPError

        error = HTTPError(self.url, 429, "rate limited", {}, None)
        with patch(
            "backend.services.threat_intelligence.urlhaus.urlopen",
            side_effect=error,
        ):
            result = self.provider.check(self.url)
        self.assertEqual(result["status"], "unavailable")

    def test_malicious_match_is_reported(self):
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
            result = self.provider.check(self.url)
        self.assertTrue(result["matched"])
        self.assertTrue(result["is_malicious"])
        self.assertIn("malware_download", result["threat_types"])

    def test_auth_key_never_leaks_in_any_result(self):
        responses = [
            FakeResponse({"query_status": "no_results"}),
            FakeResponse({"query_status": "weird"}),
            FakeResponse([]),
        ]
        for response in responses:
            with patch(
                "backend.services.threat_intelligence.urlhaus.urlopen",
                return_value=response,
            ):
                result = self.provider.check(self.url)
            self.assertNotIn("test-key", json.dumps(result))


class LiveSmokeTests(unittest.TestCase):
    """Opt-in live tests: set RUN_LIVE_TI_TESTS=1 to execute."""

    def setUp(self):
        if os.environ.get("RUN_LIVE_TI_TESTS") != "1":
            self.skipTest("live threat-intelligence tests disabled")

    def test_live_urlhaus_clean_query(self):
        key = os.getenv("URLHAUS_AUTH_KEY", "")
        if not key:
            self.skipTest("URLHAUS_AUTH_KEY not configured")
        provider = URLhausProvider(key, 10)
        result = provider.check("https://example.org")
        self.assertEqual(result["status"], "success")


if __name__ == "__main__":
    unittest.main()
