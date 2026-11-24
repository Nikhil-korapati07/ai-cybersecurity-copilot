"""
Unified Risk Engine - evidence fusion with explainable verdicts.

Phase 4 design (approved):
  * risk.score      = accumulated evidence points (override FLOORS may
                      raise it; never lowered), clamped 0-100
  * risk.verdict_category = deterministic security conclusion
                      (KNOWN_MALICIOUS > LIKELY_MALICIOUS >
                       SUSPICIOUS > LOW_RISK > NO_KNOWN_THREAT)
  * risk.level      = derived FROM verdict_category so the published
                      severity can never contradict a confirmed threat
  * risk.reasons[]  = deduplicated human-readable evidence entries

Signal weights (FROZEN - do not change):
  ML HIGH 35 / MEDIUM 20 · GSB 35 · URLhaus 25 · TI agreement +5
  NXDOMAIN 15 · age <30d 15 · age 30-90d 8 · impersonation 20
  punycode-homograph bonus +5

Approved floors: confirmed TI match 70 · punycode homograph 70 ·
brand impersonation 30 · NXDOMAIN 30 · age <7d 30 · ML HIGH alone 30.
"""

from collections.abc import Mapping

try:
    from schemas import RiskFactor, RiskResult, RiskSignal
except ModuleNotFoundError:
    from ...schemas import RiskFactor, RiskResult, RiskSignal


LOW_RISK_MAX = 30
MEDIUM_RISK_MAX = 69

MEDIUM_ML_CONTRIBUTION = 20
HIGH_ML_CONTRIBUTION = 35
GOOGLE_SAFE_BROWSING_CONTRIBUTION = 35
URLHAUS_CONTRIBUTION = 25
AGREEMENT_BONUS = 5

VERDICT_LEVEL = {
    "KNOWN_MALICIOUS": "HIGH",
    "LIKELY_MALICIOUS": "HIGH",
    "SUSPICIOUS": "MEDIUM",
    "LOW_RISK": "LOW",
    "NO_KNOWN_THREAT": "LOW",
}


class UnifiedRiskEngine:
    def calculate(
        self,
        local_ml: Mapping,
        threat_intelligence: Mapping,
        domain_intelligence: Mapping | None = None,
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

        score += self._domain_intel_contribution(
            domain_intelligence, signals, factors
        )

        # ----------------------------------------------------------
        # Phase 4: verdict derivation, floors and explainability
        # ----------------------------------------------------------
        raw_score = max(0, min(score, 100))
        di = domain_intelligence if isinstance(domain_intelligence, Mapping) else {}

        confirmed_ti = self._confirmed_ti_match(threat_intelligence)
        brand = di.get("brand_impersonation") or {}
        impersonates = bool(brand.get("impersonates"))
        homograph = brand.get("punycode_brand_impersonation") is True
        dns = di.get("dns_liveness") or {}
        nxdomain = (
            dns.get("status") == "success"
            and dns.get("resolves") is False
        )
        age = di.get("domain_age") or {}
        severe_new = (
            age.get("status") == "success"
            and age.get("age_band") == "severe_new"
        )
        corroborated = impersonates or nxdomain or severe_new

        # Approved floors (max wins; never lowers a score).
        floor = 0
        if confirmed_ti:
            floor = max(floor, 70)
        if homograph:
            floor = max(floor, 70)
        if impersonates:
            floor = max(floor, 30)
        if nxdomain:
            floor = max(floor, 30)
        if severe_new:
            floor = max(floor, 30)
        if ml_level == "HIGH":
            floor = max(floor, 30)
        score = max(raw_score, floor)
        score = max(0, min(score, 100))

        # Verdict precedence (highest wins).
        if confirmed_ti:
            verdict = "KNOWN_MALICIOUS"
        elif homograph or raw_score >= 70:
            verdict = "LIKELY_MALICIOUS"
        elif ml_level == "HIGH" and corroborated:
            verdict = "LIKELY_MALICIOUS"
        elif score > LOW_RISK_MAX:
            verdict = "SUSPICIOUS"
        elif score >= 1:
            verdict = "LOW_RISK"
        else:
            verdict = "NO_KNOWN_THREAT"

        level = VERDICT_LEVEL[verdict]

        reasons = self._build_reasons(
            factors=factors,
            domain_intelligence=di,
            threat_intelligence=threat_intelligence,
            verdict=verdict,
            raw_score=raw_score,
            floor_applied=score > raw_score,
        )

        result = RiskResult(
            score=score,
            level=level,
            verdict_category=verdict,
            reasons=reasons,
            factors=factors,
            signals=signals,
        )
        return result.model_dump()

    # ------------------------------------------------------------------
    @staticmethod
    def _confirmed_ti_match(threat_intelligence: Mapping) -> bool:
        """A TI match counts ONLY when all three conditions hold."""
        providers = (
            threat_intelligence.get("providers")
            if isinstance(threat_intelligence, Mapping)
            else None
        ) or []
        for provider in providers:
            if (
                provider.get("status") == "success"
                and provider.get("matched") is True
                and provider.get("is_malicious") is True
            ):
                return True
        return False

    @staticmethod
    def _ti_has_unavailable_provider(threat_intelligence: Mapping) -> bool:
        providers = (
            threat_intelligence.get("providers")
            if isinstance(threat_intelligence, Mapping)
            else None
        ) or []
        return any(
            p.get("status") == "unavailable" for p in providers
        )

    # ------------------------------------------------------------------
    def _build_reasons(self, *, factors, domain_intelligence,
                       threat_intelligence, verdict, raw_score,
                       floor_applied):
        """Deterministic, deduplicated human-readable evidence list."""
        reasons = []

        def add(source, signal, severity, message):
            entry = {
                "source": source,
                "signal": signal,
                "severity": severity,
                "message": message,
            }
            if entry not in reasons:
                reasons.append(entry)

        brand = (domain_intelligence or {}).get(
            "brand_impersonation"
        ) or {} if isinstance(domain_intelligence, Mapping) else {}

        # Factors are pydantic models at this stage (pre-model_dump);
        # normalize to plain mappings for uniform access.
        normalized = [
            factor if isinstance(factor, Mapping) else factor.model_dump()
            for factor in factors
        ]

        for factor in normalized:
            source = factor["source"]
            contribution = factor["contribution"]
            if contribution >= 20:
                severity = "HIGH"
            elif contribution >= 8:
                severity = "MEDIUM"
            else:
                severity = "LOW"

            if source == "phishing_ml":
                if factor["severity"] == "high":
                    add("PHISHING_ML", "PHISHING_SCORE", "HIGH",
                        "The phishing model detected strong phishing "
                        "characteristics.")
                elif factor["severity"] == "medium":
                    add("PHISHING_ML", "PHISHING_SCORE", "MEDIUM",
                        "The phishing model flagged moderately suspicious "
                        "characteristics.")
                else:
                    add("PHISHING_ML", "PHISHING_SCORE", severity,
                        factor["message"])
            elif source == "google_safe_browsing":
                add("GOOGLE_SAFE_BROWSING", "MALWARE", "HIGH",
                    "Google Safe Browsing identified this URL as a known "
                    "threat.")
            elif source == "urlhaus":
                add("URLHAUS", "MALICIOUS_URL", "HIGH",
                    "URLhaus identified this URL as a known malicious URL.")
            elif source == "threat_intelligence":
                add("THREAT_INTELLIGENCE_AGREEMENT",
                    "MULTI_PROVIDER_MATCH", "HIGH",
                    "Multiple independent threat-intelligence providers "
                    "identified the URL as malicious.")
            elif source == "domain_dns":
                add("DOMAIN_INTELLIGENCE", "NXDOMAIN", severity,
                    "The submitted domain does not currently resolve.")
            elif source == "domain_age":
                add("DOMAIN_INTELLIGENCE", "NEW_DOMAIN", severity,
                    factor["message"])
            elif source == "brand_impersonation":
                target = brand.get("impersonates") or "a protected brand"
                if brand.get("punycode_brand_impersonation"):
                    add("DOMAIN_INTELLIGENCE", "PUNYCODE_HOMOGRAPH", "HIGH",
                        f"The domain appears to use a Unicode homograph "
                        f"targeting {target}.")
                else:
                    add("DOMAIN_INTELLIGENCE", "BRAND_IMPERSONATION",
                        severity,
                        f"The domain appears to impersonate "
                        f"{str(target).capitalize()}.")
            else:
                add(source.upper(), factor["type"].upper(), severity,
                    factor["message"])

        if self._ti_has_unavailable_provider(threat_intelligence):
            add("SYSTEM", "REDUCED_VISIBILITY", "MEDIUM",
                "Some security intelligence providers were unavailable; "
                "the result is based on reduced evidence.")

        if floor_applied:
            add("SYSTEM", "EVIDENCE_FLOOR", "MEDIUM",
                f"Security conclusion '{verdict}' enforced a minimum "
                f"evidence score; accumulated evidence was {raw_score}.")

        return reasons

    # ------------------------------------------------------------------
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

    # ------------------------------------------------------------------
    @staticmethod
    def _domain_intel_contribution(domain_intelligence, signals, factors):
        """Phase-3 domain-intelligence contributions (weights frozen)."""
        added = 0
        if not isinstance(domain_intelligence, Mapping):
            return 0

        dns = domain_intelligence.get("dns_liveness") or {}
        if (
            isinstance(dns, Mapping)
            and dns.get("status") == "success"
            and dns.get("resolves") is False
        ):
            contribution = 15
            added += contribution
            signals["domain_dns"] = RiskSignal(
                available=True, status="success", matched=True,
                contribution=contribution,
            )
            factors.append(
                RiskFactor(
                    source="domain_dns",
                    type="domain_intelligence",
                    severity="high",
                    contribution=contribution,
                    message="Domain does not resolve (NXDOMAIN).",
                )
            )

        age = domain_intelligence.get("domain_age") or {}
        if (
            isinstance(age, Mapping)
            and age.get("status") == "success"
            and isinstance(age.get("domain_age_days"), int)
        ):
            days = age["domain_age_days"]
            if days < 30:
                contribution = 15
                message = f"Domain registered {days} day(s) ago (new domain)."
                severity = "high"
            elif days < 90:
                contribution = 8
                message = f"Domain registered {days} day(s) ago."
                severity = "medium"
            else:
                contribution = 0
                message = ""
                severity = "low"
            signals["domain_age"] = RiskSignal(
                available=True, status="success",
                matched=bool(contribution), contribution=contribution,
            )
            if contribution:
                added += contribution
                factors.append(
                    RiskFactor(
                        source="domain_age",
                        type="domain_intelligence",
                        severity=severity,
                        contribution=contribution,
                        message=message,
                    )
                )

        brand = domain_intelligence.get("brand_impersonation") or {}
        if (
            isinstance(brand, Mapping)
            and brand.get("status") == "success"
            and brand.get("impersonates")
        ):
            contribution = 20
            method = str(brand.get("method") or "")
            if brand.get("punycode_brand_impersonation"):
                contribution += 5
            added += contribution
            signals["brand_impersonation"] = RiskSignal(
                available=True, status="success", matched=True,
                contribution=contribution,
            )
            factors.append(
                RiskFactor(
                    source="brand_impersonation",
                    type="domain_intelligence",
                    severity="high",
                    contribution=contribution,
                    message=(
                        f"Impersonates protected brand "
                        f"'{brand['impersonates']}' ({method})."
                    ),
                )
            )
        return added