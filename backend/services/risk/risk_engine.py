from collections.abc import Mapping

try:
    from schemas import RiskFactor, RiskResult, RiskSignal
except ModuleNotFoundError:
    from ...schemas import RiskFactor, RiskResult, RiskSignal


LOW_RISK_MAX = 29
MEDIUM_RISK_MAX = 69

MEDIUM_ML_CONTRIBUTION = 20
HIGH_ML_CONTRIBUTION = 35
GOOGLE_SAFE_BROWSING_CONTRIBUTION = 35
URLHAUS_CONTRIBUTION = 25
AGREEMENT_BONUS = 5


class UnifiedRiskEngine:
    def calculate(
        self,
        local_ml: Mapping,
        threat_intelligence: Mapping,
    ) -> dict:
        score = 0
        factors = []
        signals = {}
        seen_providers = set()

        ml_level = str(local_ml.get("risk_level", "")).upper()
        if ml_level == "HIGH":
            ml_contribution = HIGH_ML_CONTRIBUTION
            classification = "high_risk"
            severity = "high"
            message = "Local phishing model classified the URL as high risk."
        elif ml_level == "MEDIUM":
            ml_contribution = MEDIUM_ML_CONTRIBUTION
            classification = "suspicious"
            severity = "medium"
            message = "Local phishing model classified the URL as suspicious."
        elif ml_level == "LOW":
            ml_contribution = 0
            classification = "low_risk"
            severity = "low"
            message = "Local phishing model classified the URL as low risk."
        else:
            ml_contribution = 0
            classification = "unknown"
            severity = "low"
            message = "Local phishing model risk level was unavailable or invalid."

        signals["phishing_ml"] = RiskSignal(
            available=ml_level in {"LOW", "MEDIUM", "HIGH"},
            classification=classification,
            contribution=ml_contribution,
        )
        if ml_contribution:
            factors.append(
                RiskFactor(
                    source="phishing_ml",
                    type="local_ml",
                    severity=severity,
                    contribution=ml_contribution,
                    message=message,
                )
            )
            score += ml_contribution

        provider_matches = 0
        for provider in threat_intelligence.get("providers", []):
            provider_name = str(provider.get("provider", "unknown"))
            if provider_name in seen_providers:
                continue
            seen_providers.add(provider_name)
            status = str(provider.get("status", "error"))
            matched = provider.get("matched") is True
            malicious = provider.get("is_malicious") is True
            provider_contribution = self._provider_contribution(provider_name)
            is_positive = (
                status == "success"
                and matched
                and malicious
                and provider_contribution > 0
            )

            signals[provider_name] = RiskSignal(
                available=status == "success",
                status=status,
                matched=provider.get("matched")
                if isinstance(provider.get("matched"), bool)
                else None,
                contribution=provider_contribution if is_positive else 0,
            )
            if not is_positive:
                continue

            provider_matches += 1
            score += provider_contribution
            factors.append(
                RiskFactor(
                    source=provider_name,
                    type="threat_intelligence",
                    severity="high",
                    contribution=provider_contribution,
                    message=f"{provider_name} reported a malicious match.",
                )
            )

        if provider_matches >= 2:
            score += AGREEMENT_BONUS
            factors.append(
                RiskFactor(
                    source="threat_intelligence",
                    type="provider_agreement",
                    severity="high",
                    contribution=AGREEMENT_BONUS,
                    message="Multiple independent threat-intelligence providers reported a match.",
                )
            )

        score = max(0, min(score, 100))
        result = RiskResult(
            score=score,
            level=self.level_for_score(score),
            factors=factors,
            signals=signals,
        )
        return result.model_dump()

    @staticmethod
    def level_for_score(score: int) -> str:
        bounded_score = max(0, min(int(score), 100))
        if bounded_score <= LOW_RISK_MAX:
            return "LOW"
        if bounded_score <= MEDIUM_RISK_MAX:
            return "MEDIUM"
        return "HIGH"

    @staticmethod
    def _provider_contribution(provider_name: str) -> int:
        contributions = {
            "google_safe_browsing": GOOGLE_SAFE_BROWSING_CONTRIBUTION,
            "urlhaus": URLHAUS_CONTRIBUTION,
        }
        return contributions.get(provider_name, 0)