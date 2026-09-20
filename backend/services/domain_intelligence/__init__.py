"""
Domain Intelligence Layer - orchestrates the three approved signals:

  D3  brand impersonation + punycode homograph detection (LOCAL,
      immediate, zero network)
  D1  DNS liveness (stdlib resolver, hard timeout)
  D2  domain age via RDAP (keyless, cached, hard timeout)

D1 and D2 run concurrently; D3 never blocks on network. Every signal
fails independently to zero-contribution evidence ("unavailable" is
never interpreted as safe by the risk engine).

The layer is gated by the DOMAIN_INTEL_ENABLED configuration flag and
is fully backwards compatible: when disabled, analyze() returns a
neutral marker and /analyze-url behaves exactly as before.
"""

import concurrent.futures
from urllib.parse import urlparse

from .dns_provider import check_dns_liveness, is_valid_registrable_domain
from .heuristics import (
    check_brand_impersonation,
    registrable_domain as _registrable_of_host,
)
from .rdap_provider import RdapProvider


class DomainIntelligenceService:
    def __init__(self, enabled: bool = True,
                 timeout_seconds: float = 2.0):
        self.enabled = enabled
        self.timeout_seconds = timeout_seconds
        self.rdap = RdapProvider(timeout_seconds=3.0)

    # ------------------------------------------------------------------
    def analyze(self, url_or_hostname: str) -> dict:
        """Return aggregated domain-intelligence evidence.

        Shape:
        {
            "status": "success"|"partial"|"unavailable"|"disabled",
            "registrable_domain": "...",
            "brand_impersonation": {...} | None,   # LOCAL_HEURISTIC
            "dns_liveness": {...} | None,          # EXTERNAL_INTELLIGENCE
            "domain_age": {...} | None,            # EXTERNAL_INTELLIGENCE
        }
        """
        if not self.enabled:
            return {"status": "disabled"}

        raw = (url_or_hostname or "").strip()
        hostname = urlparse(raw).hostname if "://" in raw else raw
        hostname = (hostname or "").lower()
        registrable = _registrable_of_host(hostname)

        # D3 - local, immediate.
        brand_evidence = check_brand_impersonation(hostname)

        result = {
            "status": "success",
            "registrable_domain": registrable,
            "brand_impersonation": brand_evidence,
            "dns_liveness": None,
            "domain_age": None,
        }

        if not is_valid_registrable_domain(registrable):
            # Nothing sensible to resolve/query (e.g. IP-literal hosts
            # or malformed input): local heuristics already ran.
            result["status"] = "partial"
            return result

        # D1 + D2 concurrently with individual timeouts.
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            dns_future = pool.submit(
                check_dns_liveness, registrable, self.timeout_seconds
            )
            rdap_future = pool.submit(self.rdap.check, registrable)
            try:
                result["dns_liveness"] = dns_future.result(
                    timeout=self.timeout_seconds + 1
                )
            except Exception:
                result["dns_liveness"] = {
                    "status": "unavailable", "source": "EXTERNAL_INTELLIGENCE"
                }
            try:
                result["domain_age"] = rdap_future.result(timeout=4.0)
            except Exception:
                result["domain_age"] = {
                    "status": "unavailable", "source": "EXTERNAL_INTELLIGENCE"
                }

        statuses = [
            result["dns_liveness"]["status"],
            result["domain_age"]["status"],
        ]
        if all(s == "success" for s in statuses):
            result["status"] = "success"
        elif any(s == "success" for s in statuses):
            result["status"] = "partial"
        else:
            result["status"] = "unavailable"
        return result


__all__ = ["DomainIntelligenceService"]