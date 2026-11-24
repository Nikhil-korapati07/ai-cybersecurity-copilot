"""
Phase 3 - Domain Intelligence Layer tests.

Covers the 25 mandated scenarios with mocked externals; live tests are
opt-in via RUN_LIVE_DI_TESTS=1.
"""

import os
import socket
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient

import backend.main as main
from backend.services.domain_intelligence import (
    DomainIntelligenceService,
)
from backend.services.domain_intelligence.dns_provider import (
    check_dns_liveness,
    is_valid_registrable_domain,
)
from backend.services.domain_intelligence.heuristics import (
    check_brand_impersonation,
    normalize_label,
    registrable_domain,
)
from backend.services.domain_intelligence.rdap_provider import RdapProvider
from backend.services.risk import UnifiedRiskEngine


def rdap_payload(reg_date):
    return {
        "ldhName": "EXAMPLE.COM",
        "events": [
            {"eventAction": "registration", "eventDate": reg_date},
            {"eventAction": "expiration", "eventDate": "2030-01-01T00:00:00Z"},
        ],
    }


class HeuristicsTests(unittest.TestCase):
    # 1. normal legitimate domain
    def test_normal_legitimate_domain_is_clear(self):
        e = check_brand_impersonation("https://zzqxvw-kjqw.org")
        self.assertIsNone(e["impersonates"])
        self.assertEqual(e["source"], "LOCAL_HEURISTIC")

    # 2. exact brand domain (allowlist)
    def test_exact_brand_domain_does_not_self_trigger(self):
        for url in ("https://paypal.com", "https://www.paypal.com",
                    "https://github.com"):
            self.assertIsNone(check_brand_impersonation(url)["impersonates"])

    # 3. leetspeak impersonation
    def test_leetspeak_impersonation_detected(self):
        e = check_brand_impersonation("https://paypa1.com")
        self.assertEqual(e["impersonates"], "paypal")
        self.assertEqual(e["method"], "normalized_exact")

    def test_leetspeak_with_suffix_detected(self):
        e = check_brand_impersonation("https://paypa1-secure.com/login")
        self.assertEqual(e["impersonates"], "paypal")
        self.assertEqual(e["method"], "containment")

    # 4. subdomain brand impersonation
    def test_subdomain_brand_impersonation_detected(self):
        for url in ("https://paypal-login.example.com",
                    "https://google-security.example.com",
                    "https://apple-support.example.com"):
            e = check_brand_impersonation(url)
            self.assertIsNotNone(e["impersonates"], url)

    # 5. high similarity domain - verifies the >=0.92 threshold gate
    def test_high_similarity_branch(self):
        from backend.services.domain_intelligence.heuristics import (
            SIMILARITY_THRESHOLD,
            _load_brand_data,
            _match_against_brands,
        )
        from difflib import SequenceMatcher

        brands, _ = _load_brand_data()
        # Near-clone clears the threshold...
        match = _match_against_brands(["githubs"], brands)
        self.assertIsNotNone(match)
        brand, score, method = match
        self.assertEqual(brand, "github")
        self.assertGreaterEqual(score, SIMILARITY_THRESHOLD)
        self.assertIn(method, {"similarity", "containment"})
        # ...while a genuinely dissimilar label never matches.
        self.assertIsNone(_match_against_brands(["githhb"], brands))
        self.assertLess(
            SequenceMatcher(None, "githhb", "github").ratio(),
            SIMILARITY_THRESHOLD,
        )

    def test_near_clone_hostname_flagged(self):
        e = check_brand_impersonation("https://githubs.com")
        self.assertEqual(e["impersonates"], "github")
        self.assertGreaterEqual(e["similarity"], 0.92)

    # 6. low similarity domain
    def test_low_similarity_not_flagged(self):
        self.assertIsNone(
            check_brand_impersonation("https://zzqxvw-kjqw.org")[
                "impersonates"
            ]
        )

    # 7. punycode domain without brand target
    def test_punycode_presence_only(self):
        e = check_brand_impersonation("https://xn--nxasmq6b.example")
        self.assertTrue(e["punycode_present"])
        self.assertFalse(e["punycode_brand_impersonation"])
        self.assertIsNone(e["impersonates"])

    # 8. punycode brand homograph
    def test_punycode_homograph_targeting_brand(self):
        for url in ("https://xn--80ak6aa92e.com", "https://xn--pple-43d.com"):
            e = check_brand_impersonation(url)
            self.assertTrue(e["punycode_present"])
            self.assertTrue(e["punycode_brand_impersonation"])
            self.assertEqual(e["impersonates"], "apple")
            self.assertEqual(e["method"], "punycode_homograph")

    def test_normalize_label_leetspeak_table(self):
        self.assertEqual(normalize_label("PayPa1"), "paypal")
        self.assertEqual(normalize_label("amaz0n"), "amazon")
        self.assertEqual(normalize_label("app1e-id"), "appleid")
        self.assertEqual(normalize_label("g00gle"), "google")

    def test_registrable_domain_helper(self):
        self.assertEqual(registrable_domain("a.b.google.com"), "google.com")
        self.assertEqual(registrable_domain("site.co.uk"), "site.co.uk")
        self.assertEqual(registrable_domain("x.y.site.co.uk"), "site.co.uk")


class DnsProviderTests(unittest.TestCase):
    # 9. NXDOMAIN
    def test_nxdomain_reports_resolves_false(self):
        result = check_dns_liveness(
            "qa-nonexistent-qx7v3k2m9z.example", timeout_seconds=2
        )
        self.assertEqual(result["status"], "success")
        self.assertFalse(result["resolves"])
        self.assertNotIn("resolves_private", result)

    def test_transient_resolver_failure_is_unavailable_not_nxdomain(self):
        with patch(
            "backend.services.domain_intelligence.dns_provider._resolve",
            side_effect=socket.gaierror(socket.EAI_AGAIN, "temporary failure"),
        ):
            result = check_dns_liveness("example.com")
        self.assertEqual(result["status"], "unavailable")
        self.assertNotIn("resolves", result)

    # 10. normal resolving domain (live but benign; stdlib resolver)
    def test_resolving_domain(self):
        result = check_dns_liveness("github.com", timeout_seconds=3)
        self.assertEqual(result["status"], "success")
        self.assertTrue(result["resolves"])
        self.assertIn("resolves_private", result)

    # 11. DNS timeout -> unavailable, zero contribution later
    def test_dns_timeout_maps_to_unavailable(self):
        class SlowFuture:
            def result(self, timeout=None):
                raise concurrent_futures_timeout()

        import concurrent.futures as cf

        def concurrent_futures_timeout():
            raise cf.TimeoutError()

        with patch(
            "backend.services.domain_intelligence.dns_provider."
            "concurrent.futures.ThreadPoolExecutor"
        ) as pool_cls:
            pool_cls.return_value.submit.return_value = SlowFuture()
            result = check_dns_liveness("github.com", timeout_seconds=0.01)
        self.assertEqual(result["status"], "unavailable")

    # 18. private/reserved DNS result detected internally
    def test_private_addresses_flagged_without_disclosure(self):
        with patch(
            "backend.services.domain_intelligence.dns_provider._resolve",
            return_value=["192.168.1.1", "10.0.0.5"],
        ):
            result = check_dns_liveness("internal.example")
        self.assertTrue(result["resolves"])
        self.assertTrue(result["resolves_private"])
        serialized = str(result)
        self.assertNotIn("192.168", serialized)
        self.assertNotIn("10.0.0", serialized)

    def test_invalid_registrable_rejected(self):
        self.assertFalse(is_valid_registrable_domain(""))
        self.assertFalse(is_valid_registrable_domain("-bad-.com"))
        self.assertTrue(is_valid_registrable_domain("example.com"))


class RdapProviderTests(unittest.TestCase):
    def setUp(self):
        self.provider = RdapProvider(timeout_seconds=1)
        self.provider.clear_cache()
        self.now = datetime(2026, 8, 23, tzinfo=timezone.utc)

    def _mock_urlopen(self, payload):
        class FakeResponse:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, size=-1):
                import json as _json

                return _json.dumps(payload).encode()

        return patch(
            "backend.services.domain_intelligence.rdap_provider.urlopen",
            return_value=FakeResponse(),
        )

    # 12. RDAP success
    def test_rdap_success_computes_age_and_band(self):
        reg = (self.now - timedelta(days=10)).isoformat().replace("+00:00", "Z")
        with self._mock_urlopen(rdap_payload(reg)):
            result = self.provider.check("example.com", now=self.now)
        self.assertEqual(result["status"], "success")
        self.assertGreaterEqual(result["domain_age_days"], 9)
        self.assertLessEqual(result["domain_age_days"], 11)
        self.assertEqual(result["age_band"], "high_new")
        self.assertEqual(result["registered_on"],
                         reg[:10])

    def test_severe_band_under_7_days(self):
        reg = (self.now - timedelta(days=3)).isoformat().replace("+00:00", "Z")
        with self._mock_urlopen(rdap_payload(reg)):
            result = self.provider.check("example.com", now=self.now)
        self.assertEqual(result["age_band"], "severe_new")

    def test_medium_band_30_to_90_days(self):
        reg = (self.now - timedelta(days=60)).isoformat().replace("+00:00", "Z")
        with self._mock_urlopen(rdap_payload(reg)):
            result = self.provider.check("example.com", now=self.now)
        self.assertEqual(result["age_band"], "medium_new")

    def test_old_domain_has_no_band(self):
        reg = (self.now - timedelta(days=4000)).isoformat().replace("+00:00", "Z")
        with self._mock_urlopen(rdap_payload(reg)):
            result = self.provider.check("example.com", now=self.now)
        self.assertIsNone(result["age_band"])

    # 13. RDAP missing events
    def test_missing_registration_event_unavailable(self):
        with self._mock_urlopen({"ldhName": "EXAMPLE.COM"}):
            result = self.provider.check("example.com", now=self.now)
        self.assertEqual(result["status"], "unavailable")

    # 14. RDAP timeout
    def test_rdap_timeout_unavailable(self):
        import urllib.error

        with patch(
            "backend.services.domain_intelligence.rdap_provider.urlopen",
            side_effect=TimeoutError,
        ):
            result = self.provider.check("example.com", now=self.now)
        self.assertEqual(result["status"], "unavailable")

    # 15. RDAP malformed response
    def test_malformed_response_unavailable(self):
        class BadResponse:
            def __enter__(self):
                return self

            def __exit__(self, *exc):
                return False

            def read(self, size=-1):
                return b"not-json{{"

        with patch(
            "backend.services.domain_intelligence.rdap_provider.urlopen",
            return_value=BadResponse(),
        ):
            result = self.provider.check("example.com", now=self.now)
        self.assertEqual(result["status"], "unavailable")

    # 16. RDAP cache hit
    def test_cache_hit_avoids_second_fetch(self):
        reg = (self.now - timedelta(days=100)).isoformat().replace("+00:00", "Z")
        with self._mock_urlopen(rdap_payload(reg)) as mock_ctx:
            first = self.provider.check("example.com", now=self.now)
        self.assertNotIn("cached", first)
        second = self.provider.check("example.com", now=self.now)
        self.assertTrue(second.get("cached"))
        self.assertEqual(first["domain_age_days"],
                         second["domain_age_days"])

    # 17. RDAP cache expiry (TTL=0 -> entry expires immediately)
    def test_cache_expiry_refetches(self):
        expiring = RdapProvider(timeout_seconds=1, cache_ttl_seconds=0)
        expiring.clear_cache()
        reg = (self.now - timedelta(days=100)).isoformat().replace("+00:00", "Z")
        with self._mock_urlopen(rdap_payload(reg)):
            first = expiring.check("example.com", now=self.now)
        self.assertNotIn("cached", first)
        with self._mock_urlopen(rdap_payload(reg)):
            again = expiring.check("example.com", now=self.now)
        self.assertNotIn("cached", again)


class ServiceOrchestrationTests(unittest.TestCase):
    # 20. disabled flag
    def test_disabled_returns_neutral_marker(self):
        service = DomainIntelligenceService(enabled=False)
        result = service.analyze("https://github.com")
        self.assertEqual(result["status"], "disabled")

    # 21. partial provider failure
    def test_partial_failure_still_returns_success_signal(self):
        service = DomainIntelligenceService(enabled=True)
        with patch(
            "backend.services.domain_intelligence.rdap_provider."
            "RdapProvider.check",
            side_effect=Exception("rdap down"),
        ):
            result = service.analyze("https://github.com")
        self.assertIn(result["status"], {"success", "partial"})
        self.assertIsNotNone(result["dns_liveness"])
        self.assertEqual(result["domain_age"]["status"], "unavailable")

    # 22. complete provider failure
    def test_total_network_failure_degrades_gracefully(self):
        service = DomainIntelligenceService(enabled=True)
        with patch(
            "backend.services.domain_intelligence."
            "check_dns_liveness",
            side_effect=Exception("dns down"),
        ), patch(
            "backend.services.domain_intelligence.rdap_provider."
            "RdapProvider.check",
            side_effect=Exception("rdap down"),
        ):
            result = service.analyze("https://github.com")
        self.assertEqual(result["status"], "unavailable")
        self.assertIsNotNone(result["brand_impersonation"])


class RiskEngineIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.engine = UnifiedRiskEngine()
        self.clean_ml = {"risk_level": "LOW"}
        self.clean_ti = {"status": "success", "providers": []}

    # 23. no-data does not become safe / does not reduce risk
    def test_no_domain_data_contributes_zero(self):
        base = self.engine.calculate(self.clean_ml, self.clean_ti)
        with_none = self.engine.calculate(
            self.clean_ml, self.clean_ti, None
        )
        unavailable = self.engine.calculate(
            self.clean_ml, self.clean_ti,
            {
                "status": "unavailable",
                "brand_impersonation": {"status": "unavailable"},
                "dns_liveness": {"status": "unavailable"},
                "domain_age": {"status": "unavailable"},
            },
        )
        self.assertEqual(base["score"], 0)
        self.assertEqual(with_none["score"], 0)
        self.assertEqual(unavailable["score"], 0)

    # 24. risk contribution values
    def test_nxdomain_contributes_15(self):
        result = self.engine.calculate(
            self.clean_ml, self.clean_ti,
            {"dns_liveness": {"status": "success", "resolves": False}},
        )
        # Factor contributes 15; Phase-4 NXDOMAIN floor raises score to 30
        self.assertEqual(result["score"], 30)
        self.assertEqual(result["verdict_category"], "LOW_RISK")
        sources = {f["source"]: f["contribution"] for f in result["factors"]}
        self.assertEqual(sources.get("domain_dns"), 15)

    def test_new_domain_contributes_15(self):
        result = self.engine.calculate(
            self.clean_ml, self.clean_ti,
            {"domain_age": {"status": "success", "domain_age_days": 12}},
        )
        self.assertEqual(result["score"], 15)

    def test_medium_age_contributes_8(self):
        result = self.engine.calculate(
            self.clean_ml, self.clean_ti,
            {"domain_age": {"status": "success", "domain_age_days": 60}},
        )
        self.assertEqual(result["score"], 8)

    def test_old_domain_contributes_zero(self):
        result = self.engine.calculate(
            self.clean_ml, self.clean_ti,
            {"domain_age": {"status": "success", "domain_age_days": 3000}},
        )
        self.assertEqual(result["score"], 0)

    def test_brand_impersonation_contributes_20(self):
        result = self.engine.calculate(
            self.clean_ml, self.clean_ti,
            {"brand_impersonation": {
                "status": "success", "impersonates": "paypal",
                "method": "containment"}},
        )
        # Factor contributes 20; Phase-4 impersonation floor raises to 30
        self.assertEqual(result["score"], 30)
        self.assertEqual(result["verdict_category"], "LOW_RISK")
        sources = {f["source"]: f["contribution"] for f in result["factors"]}
        self.assertEqual(sources.get("brand_impersonation"), 20)

    def test_punycode_homograph_adds_5_bonus(self):
        result = self.engine.calculate(
            self.clean_ml, self.clean_ti,
            {"brand_impersonation": {
                "status": "success", "impersonates": "apple",
                "method": "punycode_homograph",
                "punycode_brand_impersonation": True}},
        )
        # Factor contributes 25; homograph floor raises score to 70
        self.assertEqual(result["score"], 70)
        self.assertEqual(result["level"], "HIGH")
        self.assertEqual(result["verdict_category"], "LIKELY_MALICIOUS")
        sources = {f["source"]: f["contribution"] for f in result["factors"]}
        self.assertEqual(sources.get("brand_impersonation"), 25)

    def test_combined_signals_stack(self):
        result = self.engine.calculate(
            self.clean_ml, self.clean_ti,
            {
                "dns_liveness": {"status": "success", "resolves": False},
                "domain_age": {"status": "success", "domain_age_days": 5},
                "brand_impersonation": {
                    "status": "success", "impersonates": "apple",
                    "method": "punycode_homograph",
                    "punycode_brand_impersonation": True},
            },
        )
        # Raw stack 55; homograph floor lifts published score to 70
        self.assertEqual(result["score"], 70)
        self.assertEqual(result["level"], "HIGH")
        self.assertEqual(result["verdict_category"], "LIKELY_MALICIOUS")

    def test_existing_weights_unchanged(self):
        result = self.engine.calculate(
            {"risk_level": "HIGH"},
            {"status": "success", "providers": [
                {"provider": "google_safe_browsing", "status": "success",
                 "matched": True, "is_malicious": True}]},
        )
        self.assertEqual(result["score"], 70)  # 35 ML + 35 GSB


class ApiIntegrationTests(unittest.TestCase):
    """25. existing API response compatibility."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

        class StubTI:
            def check(self, url):
                return {"status": "not_configured", "providers": []}

        cls._original_ti = main.threat_intelligence_service
        main.threat_intelligence_service = StubTI()

    @classmethod
    def tearDownClass(cls):
        main.threat_intelligence_service = cls._original_ti

    def test_response_contains_all_legacy_keys_plus_di(self):
        response = self.client.post(
            "/analyze-url", json={"url": "https://paypa1-secure.com/login"}
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        legacy_keys = {
            "url", "risk_score", "risk_level", "verdict", "ml_confidence",
            "phishing_probability", "legitimate_probability",
            "detection_engine", "security_indicators", "feature_count",
            "local_ml", "threat_intelligence", "risk",
        }
        self.assertTrue(legacy_keys.issubset(body.keys()))
        self.assertIn("domain_intelligence", body)
        di = body["domain_intelligence"]
        self.assertEqual(di["registrable_domain"], "paypa1-secure.com")
        self.assertEqual(
            di["brand_impersonation"]["impersonates"], "paypal"
        )

    def test_risk_engine_receives_domain_evidence(self):
        response = self.client.post(
            "/analyze-url", json={"url": "https://paypa1-secure.com/login"}
        )
        body = response.json()
        factor_sources = {f["source"] for f in body["risk"]["factors"]}
        self.assertIn("brand_impersonation", factor_sources)

    def test_url_userinfo_is_redacted_from_providers_and_response(self):
        observed = {}

        class CapturingTI:
            @staticmethod
            def check(url):
                observed["url"] = url
                return {"status": "not_configured", "providers": []}

        with patch.object(main, "threat_intelligence_service", CapturingTI()), patch.object(
            main.domain_intelligence_service,
            "analyze",
            return_value={"status": "disabled"},
        ):
            response = self.client.post(
                "/analyze-url",
                json={"url": "https://account:private@example.com/login"},
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(observed["url"], "https://example.com/login")
        self.assertEqual(response.json()["url"], "https://example.com/login")
        self.assertNotIn("private", response.text)


if __name__ == "__main__":
    unittest.main()