"""
D2 - Domain age via RDAP (free, keyless, IANA-bootstrapped).

Queries https://rdap.org/domain/<registrable-domain> (which redirects
to the authoritative registry RDAP server) and extracts the
registration date from events[].

SECURITY / ROBUSTNESS PROPERTIES:
  * HTTPS with normal certificate verification (default context)
  * only validated registrable domains are queried - no arbitrary
    user-controlled URL paths
  * hard timeout (default 3s) + response size cap (256 KB)
  * no credentials, no personal data stored - only the derived age
  * per-domain cache with a 24-hour TTL keeps repeat analyses free
  * any failure -> status="unavailable", risk contribution ZERO;
    "unavailable" is never interpreted as safe by the risk engine

Evidence shape (success):
    {
        "status": "success",
        "domain_age_days": int,
        "registered_on": "YYYY-MM-DD",
        "age_band": "severe_new"|"high_new"|"medium_new"|None,
        "source": "EXTERNAL_INTELLIGENCE",
    }
"""

import json
import threading
import time
import urllib.request
from datetime import datetime, timezone
from urllib.request import Request, urlopen

from .dns_provider import is_valid_registrable_domain

RDAP_ENDPOINT = "https://rdap.org/domain/"
RESPONSE_SIZE_CAP = 256 * 1024          # 256 KB
CACHE_TTL_SECONDS = 24 * 60 * 60        # 24 hours


class _CacheEntry:
    __slots__ = ("value", "expires_at")

    def __init__(self, value, expires_at):
        self.value = value
        self.expires_at = expires_at


def _age_band(age_days):
    if age_days < 7:
        return "severe_new"
    if age_days < 30:
        return "high_new"
    if age_days < 90:
        return "medium_new"
    return None


def _extract_registration_date(data):
    """Pull the registration eventDate from an RDAP JSON document."""
    for event in data.get("events") or []:
        if event.get("eventAction") == "registration":
            raw = event.get("eventDate")
            if not raw:
                continue
            try:
                parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                return parsed.astimezone(timezone.utc)
            except ValueError:
                continue
    return None


class RdapProvider:
    def __init__(self, timeout_seconds: float = 3.0,
                 cache_ttl_seconds: int = CACHE_TTL_SECONDS):
        self.timeout_seconds = timeout_seconds
        self.cache_ttl_seconds = cache_ttl_seconds
        self._cache = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    def check(self, registrable: str, now=None) -> dict:
        """Return domain-age evidence for a validated registrable domain.

        `now` is injectable for deterministic tests of cache expiry.
        """
        base = {"source": "EXTERNAL_INTELLIGENCE"}
        name = (registrable or "").strip().lower().rstrip(".")
        if not is_valid_registrable_domain(name):
            return {**base, "status": "unavailable",
                    "error": "invalid registrable domain"}

        # Cache bookkeeping always uses wall-clock time; the injectable
        # `now` only affects the computed domain age.
        current_time = time.time()
        cached = self._cache_get(name, current_time)
        if cached is not None:
            result = dict(cached)
            result["cached"] = True
            return result

        url = RDAP_ENDPOINT + name
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/rdap+json",
                "User-Agent": "AI-Cybersecurity-Copilot/1.0",
            },
            method="GET",
        )
        try:
            with urlopen(
                request, timeout=self.timeout_seconds
            ) as response:
                payload = response.read(RESPONSE_SIZE_CAP)
            data = json.loads(payload.decode("utf-8"))
        except Exception as error:
            # Any failure (HTTP error, timeout, TLS, malformed JSON,
            # unsupported TLD) degrades to zero-contribution evidence.
            return {**base, "status": "unavailable",
                    "error": type(error).__name__}

        if not isinstance(data, dict):
            return {**base, "status": "unavailable",
                    "error": "unexpected rdap payload"}

        registered_at = _extract_registration_date(data)
        if registered_at is None:
            # Registry responded but exposes no registration event.
            return {**base, "status": "unavailable",
                    "error": "no registration event"}

        reference = (
            now if now is not None else datetime.now(timezone.utc)
        )
        if reference.tzinfo is None:
            reference = reference.replace(tzinfo=timezone.utc)
        age_days = max(0, (reference - registered_at).days)

        result = {
            **base,
            "status": "success",
            "domain_age_days": age_days,
            "registered_on": registered_at.date().isoformat(),
            "age_band": _age_band(age_days),
        }
        self._cache_put(name, result, current_time)
        return result

    # ------------------------------------------------------------------
    def _cache_get(self, name, current_time):
        with self._lock:
            entry = self._cache.get(name)
        if entry is None:
            return None
        if current_time >= entry.expires_at:
            with self._lock:
                self._cache.pop(name, None)
            return None
        return entry.value

    def _cache_put(self, name, value, current_time):
        with self._lock:
            self._cache[name] = _CacheEntry(
                dict(value), current_time + self.cache_ttl_seconds
            )

    def clear_cache(self):
        with self._lock:
            self._cache.clear()