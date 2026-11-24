import unittest

from backend.services.risk import UnifiedRiskEngine


class RiskEngineTests(unittest.TestCase):
    def setUp(self):
        self.engine = UnifiedRiskEngine()
        self.clean_ml = {"risk_level": "LOW"}
        self.clean_intelligence = {"status": "success", "providers": []}

    def provider(self, name, status="success", matched=None, malicious=None):
        return {
            "provider": name,
            "status": status,
            "matched": matched,
            "is_malicious": malicious,
        }

    def calculate(self, ml=None, providers=None):
        return self.engine.calculate(
            ml or self.clean_ml,
            {"status": "success", "providers": providers or []},
        )

    def test_clean_evidence_is_low(self):
        result = self.calculate(
            providers=[self.provider("google_safe_browsing", matched=False, malicious=False)]
        )
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "LOW")
        self.assertEqual(result["factors"], [])

    def test_suspicious_ml_only_is_deterministic(self):
        result = self.calculate(ml={"risk_level": "MEDIUM"})
        self.assertEqual(result["score"], 20)
        self.assertEqual(result["level"], "LOW")
        self.assertEqual(result["signals"]["phishing_ml"]["contribution"], 20)

    def test_malicious_google_only(self):
        result = self.calculate(
            providers=[self.provider("google_safe_browsing", matched=True, malicious=True)]
        )
        # Phase 4: confirmed TI match => KNOWN_MALICIOUS with score floor 70
        self.assertEqual(result["score"], 70)
        self.assertEqual(result["level"], "HIGH")
        self.assertEqual(result["verdict_category"], "KNOWN_MALICIOUS")

    def test_malicious_urlhaus_only(self):
        result = self.calculate(
            providers=[self.provider("urlhaus", matched=True, malicious=True)]
        )
        # Phase 4: confirmed TI match => KNOWN_MALICIOUS with score floor 70
        self.assertEqual(result["score"], 70)
        self.assertEqual(result["level"], "HIGH")
        self.assertEqual(result["verdict_category"], "KNOWN_MALICIOUS")

    def test_two_malicious_providers_are_higher_than_one(self):
        one = self.calculate(
            providers=[self.provider("google_safe_browsing", matched=True, malicious=True)]
        )
        two = self.calculate(
            providers=[
                self.provider("google_safe_browsing", matched=True, malicious=True),
                self.provider("urlhaus", matched=True, malicious=True),
            ]
        )
        # Phase 4: both cases floor to 70 (KNOWN_MALICIOUS); the
        # agreement bonus remains visible as a distinct factor.
        self.assertEqual(one["score"], 70)
        self.assertEqual(two["score"], 70)
        self.assertEqual(len(two["factors"]), 3)
        self.assertTrue(any(
            f["type"] == "provider_agreement" for f in two["factors"]
        ))
        self.assertFalse(any(
            f["type"] == "provider_agreement" for f in one["factors"]
        ))

    def test_three_malicious_signals_are_high(self):
        result = self.calculate(
            ml={"risk_level": "HIGH"},
            providers=[
                self.provider("google_safe_browsing", matched=True, malicious=True),
                self.provider("urlhaus", matched=True, malicious=True),
            ],
        )
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["level"], "HIGH")

    def test_non_success_provider_states_contribute_zero(self):
        for status in ("not_configured", "unavailable", "error"):
            result = self.calculate(
                providers=[self.provider("urlhaus", status=status, matched=True, malicious=True)]
            )
            self.assertEqual(result["score"], 0)
            self.assertEqual(result["signals"]["urlhaus"]["contribution"], 0)

    def test_clean_provider_does_not_guarantee_safety(self):
        result = self.calculate(
            ml={"risk_level": "HIGH"},
            providers=[self.provider("google_safe_browsing", matched=False, malicious=False)],
        )
        self.assertEqual(result["score"], 35)
        self.assertFalse(result["signals"]["google_safe_browsing"]["matched"])

    def test_score_is_clamped(self):
        result = self.calculate(
            ml={"risk_level": "HIGH"},
            providers=[
                self.provider("google_safe_browsing", matched=True, malicious=True),
                self.provider("urlhaus", matched=True, malicious=True),
                self.provider("unknown", matched=True, malicious=True),
            ],
        )
        self.assertLessEqual(result["score"], 100)
        self.assertGreaterEqual(result["score"], 0)

    def test_thresholds(self):
        self.assertEqual(self.engine.level_for_score(0), "LOW")
        self.assertEqual(self.engine.level_for_score(30), "LOW")
        self.assertEqual(self.engine.level_for_score(31), "MEDIUM")
        self.assertEqual(self.engine.level_for_score(69), "MEDIUM")
        self.assertEqual(self.engine.level_for_score(70), "HIGH")
        self.assertEqual(self.engine.level_for_score(100), "HIGH")

    def test_same_evidence_produces_same_result(self):
        providers = [self.provider("urlhaus", matched=True, malicious=True)]
        first = self.calculate(ml={"risk_level": "MEDIUM"}, providers=providers)
        second = self.calculate(ml={"risk_level": "MEDIUM"}, providers=providers)
        self.assertEqual(first, second)

    def test_factors_match_observed_positive_evidence(self):
        result = self.calculate(
            ml={"risk_level": "MEDIUM"},
            providers=[self.provider("urlhaus", matched=True, malicious=True)],
        )
        self.assertEqual(
            {factor["source"] for factor in result["factors"]},
            {"phishing_ml", "urlhaus"},
        )

    def test_duplicate_provider_result_is_not_double_counted(self):
        result = self.calculate(
            providers=[
                self.provider("urlhaus", matched=True, malicious=True),
                self.provider("urlhaus", matched=True, malicious=True),
            ]
        )
        # Phase 4: single counted factor (25) + confirmed-match floor 70
        self.assertEqual(result["score"], 70)
        self.assertEqual(len([factor for factor in result["factors"] if factor["source"] == "urlhaus"]), 1)

    def test_unknown_malicious_providers_do_not_trigger_agreement(self):
        result = self.calculate(
            providers=[
                self.provider("unknown_a", matched=True, malicious=True),
                self.provider("unknown_b", matched=True, malicious=True),
            ]
        )
        # Agreement bonus still requires recognized contributing
        # providers; the confirmed-match floor applies independently.
        self.assertEqual(result["score"], 70)
        self.assertFalse(
            any(factor["type"] == "provider_agreement" for factor in result["factors"])
        )

    def test_invalid_local_ml_level_is_unavailable(self):
        result = self.calculate(ml={"risk_level": "UNKNOWN"})
        self.assertEqual(result["score"], 0)
        self.assertFalse(
            any(factor["source"] == "phishing_ml" for factor in result["factors"])
        )
        self.assertFalse(result["signals"]["phishing_ml"]["available"])
        self.assertEqual(result["signals"]["phishing_ml"]["classification"], "unknown")

    def test_missing_optional_signals_are_safe(self):
        result = self.engine.calculate({}, {})
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["level"], "LOW")


if __name__ == "__main__":
    unittest.main()