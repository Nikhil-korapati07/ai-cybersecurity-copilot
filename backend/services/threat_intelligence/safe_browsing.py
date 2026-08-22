import json
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

from .base import ThreatIntelligenceProvider


class GoogleSafeBrowsingProvider(ThreatIntelligenceProvider):
    provider_name = "google_safe_browsing"
    endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find"

    def __init__(self, api_key: str, timeout_seconds: float):
        super().__init__(timeout_seconds)
        self.api_key = api_key

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def check(self, url: str) -> dict:
        if not self.configured:
            return self.result(
                "not_configured",
                message="Google Safe Browsing API key is not configured",
            )

        endpoint = f"{self.endpoint}?key={quote(self.api_key, safe='')}"
        payload = {
            "client": {
                "clientId": "ai-cybersecurity-copilot",
                "clientVersion": "1.0.0",
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        request = Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Accept": "application/json",
                "Content-Type": "application/json",
                "User-Agent": "AI-Cybersecurity-Copilot/1.0",
            },
            method="POST",
        )

        try:
            with urlopen(request, timeout=self.timeout_seconds) as response:
                data = json.loads(response.read().decode("utf-8"))
        except HTTPError as error:
            status = "unavailable" if error.code == 429 or error.code >= 500 else "failed"
            return self.result(
                status,
                message=f"Google Safe Browsing returned HTTP {error.code}",
            )
        except (URLError, TimeoutError, OSError):
            return self.result(
                "unavailable",
                message="Google Safe Browsing could not be reached",
            )
        except (ValueError, UnicodeDecodeError):
            return self.result(
                "failed",
                message="Google Safe Browsing returned an invalid response",
            )

        matches = data.get("matches")
        if matches is None:
            matches = []
        if not isinstance(matches, list):
            return self.result(
                "failed",
                message="Google Safe Browsing returned an invalid matches field",
            )

        threat_types = sorted(
            {
                str(match.get("threatType"))
                for match in matches
                if isinstance(match, dict) and match.get("threatType")
            }
        )
        matched = bool(matches)
        return self.result(
            "success",
            is_malicious=matched,
            threat_types=threat_types,
            matched=matched,
            message=(
                "Google Safe Browsing reported a threat"
                if matched
                else "Google Safe Browsing found no matching threats"
            ),
        )