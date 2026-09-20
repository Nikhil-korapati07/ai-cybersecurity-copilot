"""
Phase 1 acceptance tests for the representation-invariant phishing
service (v2) - feature parity, invariance, synthetic sanity, production
acceptance gates, calibration, and v1 rollback compatibility.
"""

import os
import sys
import unittest

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__)
)))
ML_DIR = os.path.join(REPO_ROOT, "ml")
for path in (REPO_ROOT, ML_DIR):
    if path not in sys.path:
        sys.path.insert(0, path)

import joblib  # noqa: E402

from backend.services.phishing_service import (  # noqa: E402
    EXPECTED_FEATURE_NAMES_V1,
    EXPECTED_FEATURE_NAMES_V2,
    PhishingService,
)

MODEL_PATH = os.path.join(REPO_ROOT, "ml", "phishing_model.joblib")
V1_MODEL_PATH = os.path.join(REPO_ROOT, "ml", "phishing_model_v1.joblib")

DOMAIN_FAMILY_FEATURES = 10  # first 10 of the 24 v2 features

T2_VARIATION_DOMAINS = [
    "google.com", "github.com", "microsoft.com",
    "amazon.com", "apple.com", "wikipedia.org",
]

T3_SYNTHETIC_PHISHING = [
    "http://192.168.1.1/login/verify",
    "http://secure.login.verify.account.bank.example.tk/",
    "http://example-secure-login.com/account/update/password",
    "https://bit.ly/3xYzAbC",
    "http://paypa1-secure.com/login",
    "http://example.com:8080/login",
    "http://google.com@evil-example.tk/",
    "http://secure-account-login-verify-update.com/",
    "http://example.com/%2F%2E%2E/login",
    "http://microsoft-support.xyz/verify",
    "http://appleid-apple-com-verify.tk/signin",
    "http://paypal-account-alerts.com/webscr/login/update",
]


def variation_matrix():
    urls = []
    for d in T2_VARIATION_DOMAINS:
        urls += [
            d, "www." + d,
            "https://" + d, "https://www." + d,
            "https://" + d + "/", "https://www." + d + "/",
            "https://" + d + "/search?q=test",
        ]
    return urls


class FeatureParityTests(unittest.TestCase):
    """Service extraction must equal ml/features_v2.py exactly."""

    def test_feature_parity_service_vs_ml_module(self):
        from features_v2 import (
            SUSPICIOUS_KEYWORDS,
            SUSPICIOUS_TLDS,
            extract_features_v2,
        )

        corpus = [
            "https://google.com",
            "https://www.google.com/search?q=test",
            "http://192.168.1.1/login/verify",
            "http://secure.login.verify.account.bank.example.tk/",
            "https://bit.ly/3xYzAbC",
            "http://google.com@evil-example.tk/",
            "https://xn--80ak6aa92e.com/path",
            "https://sub.domain.co.uk/page?id=7&x=1#frag",
            "http://example.com/%2F%2E%2E/login",
            "https://microsoft-support.xyz/verify",
        ]
        for url in corpus:
            self.assertEqual(
                extract_features_v2(url),
                _extract_v2_with(url, SUSPICIOUS_KEYWORDS, SUSPICIOUS_TLDS),
                f"feature mismatch for {url}",
            )

    def test_schema_lists_match_ml_module(self):
        from features_v2 import FEATURE_NAMES_V2

        self.assertEqual(EXPECTED_FEATURE_NAMES_V2, FEATURE_NAMES_V2)
        self.assertEqual(len(EXPECTED_FEATURE_NAMES_V1), 21)


def _extract_v2_with(url, keywords, tlds):
    from backend.services.phishing_service import _extract_features_v2

    return _extract_features_v2(url, list(keywords), set(tlds))


class InvarianceTests(unittest.TestCase):
    def setUp(self):
        self.service = PhishingService(MODEL_PATH)
        self.assertEqual(self.service.status, "loaded")

    def test_domain_features_invariant_across_representations(self):
        for domain in T2_VARIATION_DOMAINS:
            vectors = []
            for variant in [
                domain, "www." + domain,
                "https://" + domain, "https://www." + domain,
                "https://" + domain + "/", "https://www." + domain + "/",
                "https://" + domain + "/search?q=test",
            ]:
                normalized = self.service.normalize_url(variant)
                vectors.append(self.service.extract_features(normalized))
            domain_parts = {
                tuple(v[:DOMAIN_FAMILY_FEATURES]) for v in vectors
            }
            self.assertEqual(
                len(domain_parts), 1,
                f"domain features differ across representations "
                f"of {domain}: {domain_parts}",
            )

    def test_synthetic_phishing_feature_sanity(self):
        normalized = self.service.normalize_url(
            "http://192.168.1.1/login/verify"
        )
        feats = dict(zip(
            EXPECTED_FEATURE_NAMES_V2,
            self.service.extract_features(normalized),
        ))
        self.assertEqual(feats["is_ip_address"], 1)
        self.assertEqual(feats["is_https"], 0)
        self.assertGreaterEqual(feats["suspicious_keyword_count"], 1)

        puny = self.service.normalize_url("https://xn--80ak6aa92e.com/")
        feats = dict(zip(
            EXPECTED_FEATURE_NAMES_V2,
            self.service.extract_features(puny),
        ))
        self.assertEqual(feats["domain_has_punycode"], 1)

        suspicious_tld = self.service.normalize_url(
            "http://microsoft-support.xyz/verify"
        )
        feats = dict(zip(
            EXPECTED_FEATURE_NAMES_V2,
            self.service.extract_features(suspicious_tld),
        ))
        self.assertEqual(feats["tld_is_suspicious"], 1)


class ProductionModelAcceptanceTests(unittest.TestCase):
    """Phase-1 gates against the actual production model file."""

    @classmethod
    def setUpClass(cls):
        cls.service = PhishingService(MODEL_PATH)
        cls.package = joblib.load(MODEL_PATH)

    def test_production_model_is_v2(self):
        self.assertEqual(self.service.status, "loaded")
        self.assertGreaterEqual(self.service.schema_version, 2)
        self.assertEqual(self.package.get("schema_version"), 2)
        self.assertEqual(
            self.package["feature_names"], EXPECTED_FEATURE_NAMES_V2
        )

    def test_gate_t2_variation_matrix_at_least_40_of_42_legitimate(self):
        results = []
        for url in variation_matrix():
            normalized = self.service.normalize_url(url)
            result = self.service.analyze(normalized)
            results.append((url, result))
        legit = sum(
            1 for _, r in results if r["risk_level"] == "LOW"
        )
        for url, r in results:
            if r["risk_level"] != "LOW":
                print(f"  T2 FAIL: {url} -> {r['verdict']} "
                      f"(phish_p={r['phishing_probability']})")
        self.assertGreaterEqual(legit, 40, "T2 gate failed")

    def test_gate_t3_synthetic_phishing_at_least_11_of_12(self):
        caught = 0
        misses = []
        for url in T3_SYNTHETIC_PHISHING:
            normalized = self.service.normalize_url(url)
            result = self.service.analyze(normalized)
            if result["phishing_probability"] >= 50.0:
                caught += 1
            else:
                misses.append((url, result["phishing_probability"]))
        for url, p in misses:
            print(f"  T3 MISS: {url} (phish_p={p})")
        self.assertGreaterEqual(caught, 11, "T3 gate failed")

    def test_calibration_no_saturation_on_variation_matrix(self):
        saturated = 0
        for url in variation_matrix():
            normalized = self.service.normalize_url(url)
            result = self.service.analyze(normalized)
            confidence = max(
                result["phishing_probability"],
                result["legitimate_probability"],
            )
            if confidence > 99.5:
                saturated += 1
        self.assertLessEqual(saturated, 2)


class RollbackCompatibilityTests(unittest.TestCase):
    def test_v1_model_still_loads_and_analyzes(self):
        if not os.path.exists(V1_MODEL_PATH):
            self.skipTest("v1 rollback copy not present")
        service = PhishingService(V1_MODEL_PATH)
        self.assertEqual(service.status, "loaded")
        self.assertEqual(service.schema_version, 1)
        self.assertEqual(len(service.feature_names), 21)
        result = service.analyze(
            service.normalize_url("https://www.github.com")
        )
        self.assertIn(result["risk_level"], {"LOW", "MEDIUM", "HIGH"})
        self.assertEqual(result["feature_count"], 21)


if __name__ == "__main__":
    unittest.main()