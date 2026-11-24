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
CANDIDATE_MODEL_PATH = os.path.join(REPO_ROOT, "ml", "phishing_model_candidate.joblib")
CANDIDATE_V2_MODEL_PATH = os.path.join(
    REPO_ROOT, "ml", "phishing_model_candidate_v2.joblib"
)
V1_MODEL_PATH = os.path.join(REPO_ROOT, "ml", "phishing_model_v1.joblib")
CANDIDATE_FINAL_MODEL_PATH = os.path.join(
    REPO_ROOT, "ml", "phishing_model_candidate_final.joblib"
)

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

LEGITIMATE_DEEP_LINK_DOMAINS = [
    "cedarworks.com",
    "riverstone.org",
    "brightfield.net",
    "northstar.io",
    "meadowbrook.com",
    "clearwater.org",
    "stonebridge.net",
    "willowcreek.com",
]

LEGITIMATE_DEEP_LINK_PATHS = [
    "/",
    "/login",
    "/signin",
    "/auth/login",
    "/auth/signin",
    "/account",
    "/account/settings",
    "/dashboard",
    "/profile",
    "/settings",
    "/preferences",
    "/help",
    "/support",
    "/docs",
    "/products",
    "/products/item",
    "/cart",
    "/checkout",
    "/search?q=test",
    "/docs/getting-started",
    "/support/contact",
]

ADVERSARIAL_DEEP_LINKS = [
    "http://secure-login.example.xyz/login",
    "http://account-verify.example.top/verify",
    "http://password-reset.example.work/account/password",
    "http://paypa1-login-security.example.com/auth/login",
    "http://micros0ft-account-alert.example.net/account/verify",
    "https://xn--80ak6aa92e.com/auth/login",
    "http://secure.login.verify.account.bank.example.tk/",
    "http://google.com@evil-example.tk/login",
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

    def test_legitimate_deep_link_augmentation_covers_common_paths(self):
        from features_v2 import benign_deep_link_variants

        variants = benign_deep_link_variants("https://neutral-site.com/")
        self.assertEqual(len(variants), 20)
        self.assertIn("https://neutral-site.com/auth/login", variants)
        self.assertIn("https://neutral-site.com/dashboard", variants)
        self.assertIn("https://neutral-site.com/products/item", variants)
        self.assertIn("https://neutral-site.com/search?q=test", variants)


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


class CandidateModelRegressionTests(unittest.TestCase):
    """Candidate-only checks; the production artifact is read-only."""

    @classmethod
    def setUpClass(cls):
        if not os.path.exists(CANDIDATE_MODEL_PATH):
            raise unittest.SkipTest("candidate model has not been trained")
        cls.production = PhishingService(MODEL_PATH)
        cls.candidate = PhishingService(CANDIDATE_MODEL_PATH)
        if cls.candidate.status != "loaded":
            raise AssertionError("candidate model did not load")
        # Candidate v2 - may not exist yet; skip if absent
        cls.candidate_v2 = None
        if os.path.exists(CANDIDATE_V2_MODEL_PATH):
            cls.candidate_v2 = PhishingService(CANDIDATE_V2_MODEL_PATH)
            if cls.candidate_v2.status != "loaded":
                cls.candidate_v2 = None
        # Final candidate - may not exist yet; skip if absent
        cls.candidate_final = None
        if os.path.exists(CANDIDATE_FINAL_MODEL_PATH):
            cls.candidate_final = PhishingService(CANDIDATE_FINAL_MODEL_PATH)
            if cls.candidate_final.status != "loaded":
                cls.candidate_final = None

    def probabilities(self, service, urls):
        results = [service.analyze(service.normalize_url(url)) for url in urls]
        return [result["phishing_probability"] for result in results], results

    def test_generic_legitimate_deep_links_are_less_likely_high(self):
        from features_v2 import LEGITIMATE_DEEP_LINK_PATHS as ALL_PATHS

        legitimate_urls = [
            f"https://{domain}{path}"
            for domain in LEGITIMATE_DEEP_LINK_DOMAINS
            for path in ALL_PATHS
        ]
        self.assertEqual(len(legitimate_urls), 160)
        old_probabilities, old_results = self.probabilities(
            self.production, legitimate_urls
        )
        new_probabilities, new_results = self.probabilities(
            self.candidate, legitimate_urls
        )
        old_high = sum(result["risk_level"] == "HIGH" for result in old_results)
        new_high = sum(result["risk_level"] == "HIGH" for result in new_results)

        self.assertLess(new_high, old_high)
        self.assertLess(
            sum(new_probabilities) / len(new_probabilities),
            sum(old_probabilities) / len(old_probabilities),
        )

    def test_candidate_preserves_synthetic_phishing_detection(self):
        old_probabilities, _ = self.probabilities(
            self.production, T3_SYNTHETIC_PHISHING
        )
        new_probabilities, _ = self.probabilities(
            self.candidate, T3_SYNTHETIC_PHISHING
        )
        old_caught = sum(probability >= 50 for probability in old_probabilities)
        new_caught = sum(probability >= 50 for probability in new_probabilities)

        self.assertGreaterEqual(new_caught, 11)
        self.assertGreaterEqual(new_caught, old_caught)

    def test_candidate_v2_preserves_synthetic_phishing(self):
        """Candidate V2 must still detect synthetic phishing (>= 11/12)."""
        if self.candidate_v2 is None:
            self.skipTest("candidate v2 not trained")
        _, results = self.probabilities(self.candidate_v2, T3_SYNTHETIC_PHISHING)
        caught = sum(r["phishing_probability"] >= 50 for r in results)
        self.assertGreaterEqual(caught, 11, f"V2 must catch >= 11 T3: got {caught}")

    def test_candidate_preserves_adversarial_deep_link_detection(self):
        old_probabilities, _ = self.probabilities(
            self.production, ADVERSARIAL_DEEP_LINKS
        )
        new_probabilities, _ = self.probabilities(
            self.candidate, ADVERSARIAL_DEEP_LINKS
        )
        old_caught = sum(probability >= 50 for probability in old_probabilities)
        new_caught = sum(probability >= 50 for probability in new_probabilities)

        self.assertGreaterEqual(new_caught, 6)
        self.assertGreaterEqual(new_caught, old_caught)

    def test_candidate_v2_preserves_adversarial_detection(self):
        """Candidate V2 must still detect adversarial deep-link phishing."""
        if self.candidate_v2 is None:
            self.skipTest("candidate v2 not trained")
        _, results = self.probabilities(self.candidate_v2, ADVERSARIAL_DEEP_LINKS)
        caught = sum(r["phishing_probability"] >= 50 for r in results)
        self.assertGreaterEqual(caught, 6, f"V2 must catch >= 6 adversarial: got {caught}")

    def test_legitimate_multisegment_paths_not_automatically_phishing(self):
        """Multi-segment paths on legitimate domains must NOT be auto-HIGH."""
        from features_v2 import LEGITIMATE_DEEP_LINK_PATHS as ALL_PATHS
        multisegment = [
            p for p in ALL_PATHS
            if p.count("/") >= 2 and not p.startswith("/search")
        ]
        urls = [
            f"https://{domain}{path}"
            for domain in LEGITIMATE_DEEP_LINK_DOMAINS
            for path in multisegment
        ]
        # Prefer V2 when available; fall back to v1 candidate for regression
        # visibility when V2 has not yet been trained.
        service = self.candidate_v2 if self.candidate_v2 is not None else self.candidate
        _, results = self.probabilities(service, urls)
        high = sum(r["risk_level"] == "HIGH" for r in results)
        medium = sum(r["risk_level"] == "MEDIUM" for r in results)
        fp_rate = (high + medium) / len(urls)
        self.assertLess(
            fp_rate, 0.30,
            f"Multi-segment FP rate {fp_rate:.2%} too high: {high}H+{medium}M/{len(urls)}"
        )

    def test_legitimate_io_domains_not_systematically_flagged(self):
        """Legitimate .io domains must not be systematically flagged as phishing."""
        io_domains = [
            "neutralsite.io", "devhost.io", "cloudtools.io",
            "webconnect.io", "databridge.io", "apphost.io",
            "netportal.io", "hostbridge.io", "codetech.io", "sitetool.io",
        ]
        from features_v2 import LEGITIMATE_DEEP_LINK_PATHS as ALL_PATHS
        urls = [
            f"https://{domain}{path}"
            for domain in io_domains
            for path in ALL_PATHS
        ]
        # Prefer V2 when available; fall back to v1 candidate for regression
        # visibility when V2 has not yet been trained.
        service = self.candidate_v2 if self.candidate_v2 is not None else self.candidate
        _, results = self.probabilities(service, urls)
        high = sum(r["risk_level"] == "HIGH" for r in results)
        medium = sum(r["risk_level"] == "MEDIUM" for r in results)
        fp_rate = (high + medium) / len(urls)
        self.assertLess(
            fp_rate, 0.25,
            f".io FP rate {fp_rate:.2%} too high: {high}H+{medium}M"
        )

    def test_legitimate_short_domain_deep_path(self):
        """Short registrable domain + deep path should not be automatically HIGH."""
        short_domains = [
            "go.co", "web.co", "app.co", "net.org", "data.net",
            "dev.io", "app.io", "web.io", "go.app", "my.app",
            "code.dev", "site.io", "host.io", "tool.dev", "blog.io",
            "data.co", "code.co", "tool.io", "host.co", "site.dev",
            "neut.site", "dev.host", "app.host", "web.tool", "get.site",
        ]
        deep_paths = [
            "/products/item", "/support/contact", "/dashboard",
            "/preferences", "/docs/getting-started", "/account/settings",
        ]
        urls = [
            f"https://{domain}{path}"
            for domain in short_domains
            for path in deep_paths
        ]
        # Prefer V2 when available; fall back to v1 candidate for regression
        # visibility when V2 has not yet been trained.
        service = self.candidate_v2 if self.candidate_v2 is not None else self.candidate
        _, results = self.probabilities(service, urls)
        high = sum(r["risk_level"] == "HIGH" for r in results)
        self.assertLess(
            high / len(urls), 0.20,
            f"Too many HIGH on short+deep: {high}/{len(urls)}"
        )

    def test_suspicious_domains_with_legitimate_paths_remain_high(self):
        """Suspicious domains using deep paths must remain HIGH."""
        suspicious_domains_with_paths = [
            "http://secure-login.example.xyz/products/item",
            "http://secure-login.example.xyz/support/contact",
            "http://paypa1-secure.com/products/item",
            "http://account-verify.example.top/docs/getting-started",
            "http://paypa1-login-security.example.com/support/contact",
            "http://secure.login.verify.account.bank.example.tk/",
            "http://google.com@evil-example.tk/products/item",
            "http://microsoft-support.xyz/docs/getting-started",
        ]
        _, results = self.probabilities(
            self.candidate, suspicious_domains_with_paths
        )
        high = sum(r["risk_level"] == "HIGH" for r in results)
        self.assertGreaterEqual(
            high, 5,
            f"Suspicious deep-path URLs should be HIGH: {high}/8"
        )

    def test_candidate_v2_reduces_remaining_false_positives(self):
        """Candidate V2 must reduce the 48 remaining legitimate FPs."""
        if self.candidate_v2 is None:
            self.skipTest("candidate v2 not trained")
        from features_v2 import LEGITIMATE_DEEP_LINK_PATHS as ALL_PATHS

        urls = [
            f"https://{domain}{path}"
            for domain in LEGITIMATE_DEEP_LINK_DOMAINS
            for path in ALL_PATHS
        ]
        _, v1_results = self.probabilities(self.candidate, urls)
        _, v2_results = self.probabilities(self.candidate_v2, urls)
        v1_fp = sum(r["risk_level"] in ("MEDIUM", "HIGH") for r in v1_results)
        v2_fp = sum(r["risk_level"] in ("MEDIUM", "HIGH") for r in v2_results)
        v2_high = sum(r["risk_level"] == "HIGH" for r in v2_results)
        self.assertLess(
            v2_fp, v1_fp,
            f"V2 FP={v2_fp} must be < v1 FP={v1_fp}"
        )
        self.assertLessEqual(
            v2_high, 5,
            f"V2 HIGH FPs={v2_high} must be <= 5"
        )

    def test_candidate_v2_suspicious_domains_deep_paths_still_high(self):
        """Suspicious domains with legit-looking paths must stay HIGH on V2."""
        if self.candidate_v2 is None:
            self.skipTest("candidate v2 not trained")
        suspicious_with_deep_paths = [
            "http://secure-login.example.xyz/products/item",
            "http://secure-login.example.xyz/support/contact",
            "http://paypa1-secure.com/products/item",
            "http://account-verify.example.top/docs/getting-started",
            "http://paypa1-login-security.example.com/support/contact",
            "http://secure.login.verify.account.bank.example.tk/",
        ]
        _, results = self.probabilities(
            self.candidate_v2, suspicious_with_deep_paths
        )
        high = sum(r["risk_level"] == "HIGH" for r in results)
        self.assertGreaterEqual(
            high, 4,
            f"V2: suspicious deep-path URLs should be HIGH: {high}/6"
        )


class FinalCandidateTests(unittest.TestCase):
    """Validation tests for phishing_model_candidate_final.joblib."""

    @classmethod
    def setUpClass(cls):
        if not os.path.exists(CANDIDATE_FINAL_MODEL_PATH):
            raise unittest.SkipTest("final candidate model has not been trained")
        cls.candidate_final = PhishingService(CANDIDATE_FINAL_MODEL_PATH)
        if cls.candidate_final.status != "loaded":
            raise AssertionError("final candidate model did not load")

    def probabilities(self, service, urls):
        results = [service.analyze(service.normalize_url(url)) for url in urls]
        return [result["phishing_probability"] for result in results], results

    def test_final_candidate_preserves_synthetic_phishing_detection(self):
        """Final candidate must still detect synthetic phishing (>= 11/12)."""
        _, results = self.probabilities(
            self.candidate_final, T3_SYNTHETIC_PHISHING
        )
        phish = sum(
            r["risk_level"] in ("HIGH", "MEDIUM") for r in results
        )
        self.assertGreaterEqual(
            phish, 11,
            f"Final: synthetic phishing should be detected: {phish}/12"
        )

    def test_final_candidate_preserves_adversarial_detection(self):
        """Final candidate must still detect adversarial deep-link phishing."""
        _, results = self.probabilities(
            self.candidate_final, ADVERSARIAL_DEEP_LINKS
        )
        phish = sum(
            r["risk_level"] in ("HIGH", "MEDIUM") for r in results
        )
        self.assertGreaterEqual(
            phish, 6,
            f"Final: adversarial should be detected: {phish}/8"
        )

    def test_final_candidate_deep_link_fps(self):
        """Final candidate deep-link false positives (T4)."""
        urls = [
            f"https://{domain}{path}"
            for domain in LEGITIMATE_DEEP_LINK_DOMAINS
            for path in LEGITIMATE_DEEP_LINK_PATHS
        ]
        _, results = self.probabilities(self.candidate_final, urls)
        fp = sum(r["risk_level"] in ("MEDIUM", "HIGH") for r in results)
        print(f"Final candidate T4: {fp}/160 deep-link false positives")
        # V2 had 0 FPs; final candidate may have a few but should be
        # significantly fewer than production (which has ~152)
        self.assertLess(
            fp, 40,
            f"Final: deep-link FPs should be < 40 (V2 had 0): {fp}/160"
        )

    def test_final_candidate_suspicious_domains_deep_paths_still_high(self):
        """Final candidate: suspicious domains with deep paths still HIGH."""
        suspicious_with_deep_paths = [
            "http://secure-login.example.xyz/products/item",
            "http://secure-login.example.xyz/support/contact",
            "http://paypa1-secure.com/products/item",
            "http://account-verify.example.top/docs/getting-started",
            "http://paypa1-login-security.example.com/support/contact",
            "http://secure.login.verify.account.bank.example.tk/",
        ]
        _, results = self.probabilities(
            self.candidate_final, suspicious_with_deep_paths
        )
        high = sum(r["risk_level"] == "HIGH" for r in results)
        self.assertGreaterEqual(
            high, 4,
            f"Final: suspicious deep-path URLs should be HIGH: {high}/6"
        )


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