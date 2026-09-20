import json
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from .base import ThreatIntelligenceProvider

try:  # Mozilla CA bundle; fixes hosts whose chain is incomplete in the
    import certifi  # OS trust store (e.g. SwissSign on Windows).
except ImportError:  # pragma: no cover - certifi is a transitive dep
    certifi = None


def _normalize_urlhaus_online(value):
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        normalized = value.strip().lower()
        if normalized == "yes":
            return True
        if normalized == "no":
            return False
    return None


class URLhausProvider(ThreatIntelligenceProvider):
    provider_name = "urlhaus"
    endpoint = "https://urlhaus-api.abuse.ch/v1/url/"

    def __init__(self, auth_key: str, timeout_seconds: float):
        super().__init__(timeout_seconds)
        self.auth_key = auth_key
        self.ssl_context = self._build_ssl_context()

    @staticmethod
    def _build_ssl_context() -> ssl.SSLContext:
        """Trust BOTH the OS store and the Mozilla/certifi bundle.

        Strictly additive public-trust material: verification stays ON
        with full hostname checking. This repairs providers whose CA
        (e.g. SwissSign) is present in the Mozilla bundle but missing
        from the local OS store, without disabling any TLS check.
        """
        context = ssl.create_default_context()
        if certifi is not None:
            try:
                context.load_verify_locations(certifi.where())
            except Exception:  # pragma: no cover - defensive
                pass
        return context

    @property
    def configured(self) -> bool:
        return bool(self.auth_key)

    def check(self, url: str) -> dict:
        if not self.configured:
            return self.result(
                "not_configured",
                message="URLhaus authentication key is not configured",
            )

        request = Request(
            self.endpoint,
            data=urlencode({"url": url}).encode("utf-8"),
            headers={
                "Accept": "application/json",
                "Auth-Key": self.auth_key,
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": "AI-Cybersecurity-Copilot/1.0",
            },
            method="POST",
        )

        try:
            with urlopen(
                request,
                timeout=self.timeout_seconds,
                context=self.ssl_context,
            ) as response:
                data = json.loads(response.read().decode("utf-8"))
        except HTTPError as error:
            status = "unavailable" if error.code == 429 or error.code >= 500 else "failed"
            return self.result(
                status,
                message=f"URLhaus returned HTTP {error.code}",
            )
        except (URLError, TimeoutError, OSError):
            return self.result(
                "unavailable",
                message="URLhaus could not be reached",
            )
        except (ValueError, UnicodeDecodeError):
            return self.result(
                "failed",
                message="URLhaus returned an invalid response",
            )

        if not isinstance(data, dict):
            return self.result(
                "failed",
                message="URLhaus returned an invalid response",
            )

        query_status = data.get("query_status")
        if query_status == "no_results":
            return self.result(
                "success",
                is_malicious=False,
                matched=False,
                message="URLhaus found no matching URL record",
            )
        if query_status != "ok":
            return self.result(
                "failed",
                message="URLhaus returned an unexpected response",
            )

        threat_types = []
        threat = data.get("threat")
        if threat:
            threat_types.append(str(threat))
        tags = data.get("tags")
        if isinstance(tags, list):
            threat_types.extend(str(tag) for tag in tags if tag)

        matched = _normalize_urlhaus_online(data.get("urlhaus_online"))
        return self.result(
            "success",
            is_malicious=matched,
            threat_types=sorted(set(threat_types)),
            matched=matched,
            message=(
                "URLhaus reported a matching URL record"
                if matched is True
                else "URLhaus returned a clean URL record"
                if matched is False
                else "URLhaus returned an unrecognized online-status value"
            ),
        )