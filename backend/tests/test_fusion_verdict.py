"""
Phase 4 - Evidence-fusion verdict/reasons regression tests.

Covers the approved 22-case matrix. Every test asserts
risk.score, risk.level, risk.verdict_category and risk.reasons.
"""

import unittest

from fastapi.testclient import TestClient

import backend.main as main
from backend.services.risk import UnifiedRiskEngine


def provider(name, status="success", matched=False, malicious=False):
    return {
        "provider": name,
        "status": status,
        "matched": matched,
        "is_malicious": malicious if status == "success" else None,
    }


def gsb_malicious():
    return provider("google_safe_browsing", matched=True, malicious=True)


def urlhaus_malicious():
    return provider("urlhaus", matched=True, malicious=True)


def ti(providers):
    return {"status": "success", "providers": providers}


CLEAN_ML_LOW = {"risk_level": "LOW"}
HIGH_ML = {"risk_level": "HIGH"}
MEDIUM_ML = {"risk_level": "MEDIUM"}

DI_CLEAN = {
    "status": "success",
    "brand_impersonation": {"status": "success", "impersonates": None},
    "dns_liveness": {"status": "success", "resolves": True,
                     "resolves_private": False},
    "domain_age": {"status": "success", "domain_age_days": 3000,
                   "age_band": None},
}


def di_with(**overrides):
    base = {
        "status": "success",
        "brand_impersonation": {"status": "success", "impersonates": None},
        "dns_liveness": {"status": "success", "resolves": True,
                         "resolves_private": False},
        "domain_age": {"status": "success", "domain_age_days": 3000,
                       "age_band": None},
    }
    for key, value in overrides.items():
        merged = dict(base[key])
        merged.update(value)
        base[key] = merged
    return base


class FusionVerdictTests(unittest.TestCase):
    def setUp(self):
        self.engine = UnifiedRiskEngine()

    def calc(self, ml=CLEAN_ML_LOW, providers=None, di=DI_CLEAN):
        return self.engine.calculate(ml, ti(providers or []), di)

    # 1. clean legitimate
    def test_1_clean_legitimate(self):
        r = self.calc()
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["level"], "LOW")
        self.assertEqual(r["verdict_category"], "NO_KNOWN_THREAT")
        self.assertEqual(r["reasons"], [])

    # 2. ML false positive (ML HIGH, everything else clean)
    def test_2_ml_false_positive(self):
        r = self.calc(ml=HIGH_ML)
        self.assertEqual(r["score"], 35)
        self.assertEqual(r["level"], "MEDIUM")
        self.assertEqual(r["verdict_category"], "SUSPICIOUS")
        signals = [(x["source"], x["signal"]) for x in r["reasons"]]
        self.assertIn(("PHISHING_ML", "PHISHING_SCORE"), signals)

    # 3. GSB malicious with ML low
    def test_3_gsb_malicious_ml_low(self):
        r = self.calc(providers=[gsb_malicious()])
        self.assertEqual(r["score"], 70)          # floor applied (raw 35)
        self.assertEqual(r["level"], "HIGH")
        self.assertEqual(r["verdict_category"], "KNOWN_MALICIOUS")
        signals = [(x["source"], x["signal"]) for x in r["reasons"]]
        self.assertIn(("GOOGLE_SAFE_BROWSING", "MALWARE"), signals)
        self.assertIn(("SYSTEM", "EVIDENCE_FLOOR"), signals)

    # 4. URLhaus malicious with ML low
    def test_4_urlhaus_malicious_ml_low(self):
        r = self.calc(providers=[urlhaus_malicious()])
        self.assertEqual(r["score"], 70)
        self.assertEqual(r["level"], "HIGH")
        self.assertEqual(r["verdict_category"], "KNOWN_MALICIOUS")
        signals = [(x["source"], x["signal"]) for x in r["reasons"]]
        self.assertIn(("URLHAUS", "MALICIOUS_URL"), signals)

    # 5. both TI providers malicious
    def test_5_both_providers_malicious(self):
        r = self.calc(providers=[gsb_malicious(), urlhaus_malicious()])
        self.assertEqual(r["score"], 70)          # raw 65 + agreement, floored
        self.assertEqual(r["level"], "HIGH")
        self.assertEqual(r["verdict_category"], "KNOWN_MALICIOUS")
        signals = [(x["source"], x["signal"]) for x in r["reasons"]]
        self.assertIn(("THREAT_INTELLIGENCE_AGREEMENT",
                       "MULTI_PROVIDER_MATCH"), signals)

    # 6. ML HIGH only
    def test_6_ml_high_only(self):
        r = self.calc(ml=HIGH_ML)
        self.assertEqual(r["score"], 35)
        self.assertEqual(r["level"], "MEDIUM")
        self.assertEqual(r["verdict_category"], "SUSPICIOUS")

    # 7. brand impersonation (ML low)
    def test_7_brand_impersonation(self):
        r = self.calc(di=di_with(brand_impersonation={
            "status": "success", "impersonates": "paypal",
            "method": "containment"}))
        self.assertEqual(r["score"], 30)          # floor applied (raw 20)
        self.assertEqual(r["level"], "MEDIUM")
        self.assertEqual(r["verdict_category"], "SUSPICIOUS")
        signals = [(x["source"], x["signal"]) for x in r["reasons"]]
        self.assertIn(("DOMAIN_INTELLIGENCE", "BRAND_IMPERSONATION"),
                      signals)

    # 8. punycode homograph (ML low)
    def test_8_punycode_homograph(self):
        r = self.calc(di=di_with(brand_impersonation={
            "status": "success", "impersonates": "apple",
            "method": "punycode_homograph",
            "punycode_brand_impersonation": True}))
        self.assertEqual(r["score"], 70)          # floor applied (raw 25)
        self.assertEqual(r["level"], "HIGH")
        self.assertEqual(r["verdict_category"], "LIKELY_MALICIOUS")
        signals = [(x["source"], x["signal"]) for x in r["reasons"]]
        self.assertIn(("DOMAIN_INTELLIGENCE", "PUNYCODE_HOMOGRAPH"),
                      signals)

    # 9. domain < 7 days
    def test_9_domain_under_7_days(self):
        r = self.calc(di=di_with(domain_age={
            "status": "success", "domain_age_days": 3,
            "age_band": "severe_new"}))
        self.assertEqual(r["score"], 30)          # floor applied (raw 15)
        self.assertEqual(r["level"], "MEDIUM")
        self.assertEqual(r["verdict_category"], "SUSPICIOUS")

    # 10. domain 7-30 days -> NO automatic suspicious floor
    def test_10_domain_7_to_30_days_no_floor(self):
        r = self.calc(di=di_with(domain_age={
            "status": "success", "domain_age_days": 12,
            "age_band": "high_new"}))
        self.assertEqual(r["score"], 15)
        self.assertEqual(r["level"], "LOW")
        self.assertEqual(r["verdict_category"], "LOW_RISK")

    # 11. NXDOMAIN
    def test_11_nxdomain(self):
        r = self.calc(di=di_with(dns_liveness={
            "status": "success", "resolves": False}))
        self.assertEqual(r["score"], 30)          # floor applied (raw 15)
        self.assertEqual(r["level"], "MEDIUM")
        self.assertEqual(r["verdict_category"], "SUSPICIOUS")
        signals = [(x["source"], x["signal"]) for x in r["reasons"]]
        self.assertIn(("DOMAIN_INTELLIGENCE", "NXDOMAIN"), signals)

    # 12. combined signals
    def test_12_combined_signals(self):
        di = di_with(
            dns_liveness={"status": "success", "resolves": False},
            domain_age={"status": "success", "domain_age_days": 5,
                        "age_band": "severe_new"},
            brand_impersonation={
                "status": "success", "impersonates": "apple",
                "method": "punycode_homograph",
                "punycode_brand_impersonation": True},
        )
        r = self.calc(ml=MEDIUM_ML, di=di)
        self.assertGreaterEqual(r["score"], 75)
        self.assertEqual(r["level"], "HIGH")
        self.assertEqual(r["verdict_category"], "LIKELY_MALICIOUS")
        self.assertGreaterEqual(len(r["reasons"]), 4)

    # 13. URLhaus unavailable
    def test_13_urlhaus_unavailable_reduced_visibility_once(self):
        r = self.calc(providers=[
            provider("google_safe_browsing"),
            provider("urlhaus", status="unavailable"),
        ])
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["verdict_category"], "NO_KNOWN_THREAT")
        system_reasons = [x for x in r["reasons"] if x["source"] == "SYSTEM"]
        self.assertEqual(len(system_reasons), 1)
        self.assertEqual(system_reasons[0]["signal"], "REDUCED_VISIBILITY")

    # 14. GSB unavailable
    def test_14_gsb_unavailable(self):
        r = self.calc(providers=[
            provider("google_safe_browsing", status="unavailable"),
            provider("urlhaus"),
        ])
        self.assertEqual(r["verdict_category"], "NO_KNOWN_THREAT")
        self.assertEqual(
            len([x for x in r["reasons"] if x["source"] == "SYSTEM"]), 1
        )

    # 15. all TI unavailable
    def test_15_all_ti_unavailable(self):
        r = self.calc(providers=[
            provider("google_safe_browsing", status="unavailable"),
            provider("urlhaus", status="unavailable"),
        ])
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["level"], "LOW")
        self.assertEqual(r["verdict_category"], "NO_KNOWN_THREAT")
        self.assertEqual(
            len([x for x in r["reasons"] if x["signal"]
                 == "REDUCED_VISIBILITY"]), 1
        )

    # 16. ML low + GSB malicious (explicit precedence check)
    def test_16_ml_low_gsb_malicious_precedence(self):
        r = self.calc(providers=[gsb_malicious()])
        self.assertEqual(r["verdict_category"], "KNOWN_MALICIOUS")
        self.assertEqual(r["level"], "HIGH")

    # 17. ML low + URLhaus malicious (explicit precedence check)
    def test_17_ml_low_urlhaus_malicious_precedence(self):
        r = self.calc(providers=[urlhaus_malicious()])
        self.assertEqual(r["verdict_category"], "KNOWN_MALICIOUS")
        self.assertEqual(r["level"], "HIGH")

    # 18. ML high + TI clean -> capped at SUSPICIOUS
    def test_18_ml_high_ti_clean_capped(self):
        r = self.calc(ml=HIGH_ML, providers=[
            provider("google_safe_browsing"),
            provider("urlhaus"),
        ])
        self.assertEqual(r["score"], 35)
        self.assertEqual(r["verdict_category"], "SUSPICIOUS")
        self.assertNotEqual(r["verdict_category"], "LIKELY_MALICIOUS")

    # 19. RDAP unavailable contributes nothing
    def test_19_rdap_unavailable_zero_contribution(self):
        r = self.calc(di=di_with(domain_age={"status": "unavailable"}))
        self.assertEqual(r["score"], 0)
        self.assertEqual(r["verdict_category"], "NO_KNOWN_THREAT")
        self.assertNotIn("domain_age",
                         [f["source"] for f in r["factors"]])

    # 20. duplicate provider failures -> single SYSTEM reason
    def test_20_duplicate_failure_reasons_deduped(self):
        r = self.calc(providers=[
            provider("google_safe_browsing", status="unavailable"),
            provider("urlhaus", status="unavailable"),
            provider("urlhaus", status="unavailable"),
        ])
        reduced = [x for x in r["reasons"]
                   if x["signal"] == "REDUCED_VISIBILITY"]
        self.assertEqual(len(reduced), 1)

    # 21. deterministic identical inputs
    def test_21_deterministic(self):
        a = self.calc(ml=HIGH_ML, providers=[gsb_malicious()])
        b = self.calc(ml=HIGH_ML, providers=[gsb_malicious()])
        self.assertEqual(a, b)

    # 14b. edge: matched=True but is_malicious=None must NOT be KNOWN
    def test_edge_matched_without_malicious_not_known(self):
        r = self.calc(providers=[
            provider("google_safe_browsing", matched=True,
                     malicious=False),
        ])
        self.assertNotEqual(r["verdict_category"], "KNOWN_MALICIOUS")
        self.assertEqual(r["score"], 0)

    def test_edge_matched_none_malicious_not_known(self):
        r = self.calc(providers=[{
            "provider": "urlhaus", "status": "success",
            "matched": True, "is_malicious": None}])
        self.assertNotEqual(r["verdict_category"], "KNOWN_MALICIOUS")


class FusionApiCompatibilityTests(unittest.TestCase):
    """22. additive fields inside risk{}; legacy contract intact."""

    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(main.app)

        class StubTI:
            def check(self, url):
                return {"status": "not_configured", "providers": []}

        cls._original = main.threat_intelligence_service
        main.threat_intelligence_service = StubTI()

    @classmethod
    def tearDownClass(cls):
        main.threat_intelligence_service = cls._original

    def test_analyze_url_additive_fields_and_legacy_keys(self):
        response = self.client.post(
            "/analyze-url", json={"url": "https://paypa1-secure.com/login"}
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        legacy = {"url", "risk_score", "risk_level", "verdict",
                  "ml_confidence", "phishing_probability",
                  "legitimate_probability", "detection_engine",
                  "security_indicators", "feature_count", "local_ml",
                  "threat_intelligence", "risk"}
        self.assertTrue(legacy.issubset(body.keys()))
        risk = body["risk"]
        self.assertIn("verdict_category", risk)
        self.assertIn("reasons", risk)
        self.assertIsInstance(risk["reasons"], list)
        # verdict/level consistency invariant
        mapping = {"KNOWN_MALICIOUS": "HIGH", "LIKELY_MALICIOUS": "HIGH",
                   "SUSPICIOUS": "MEDIUM", "LOW_RISK": "LOW",
                   "NO_KNOWN_THREAT": "LOW"}
        self.assertEqual(mapping[risk["verdict_category"]], risk["level"])
        # Rule D: ML HIGH + brand impersonation => LIKELY_MALICIOUS
        self.assertEqual(risk["verdict_category"], "LIKELY_MALICIOUS")
        self.assertTrue(any(
            x["signal"] == "BRAND_IMPERSONATION" for x in risk["reasons"]
        ))


if __name__ == "__main__":
    unittest.main()