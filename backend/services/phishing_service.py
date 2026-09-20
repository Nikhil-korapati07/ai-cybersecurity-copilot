"""
Phishing inference service - dual-mode (v1 legacy / v2 invariant).

v2 (schema_version=2) uses 24 representation-invariant features:
domain-family features are computed on the registrable domain with a
leading "www." stripped, so google.com and www.google.com produce
IDENTICAL domain features. The model itself is probability-calibrated.

The loader dispatches on the saved package's feature_names:
  * v2 feature list -> invariant extraction (preferred)
  * v1 feature list -> legacy extraction (rollback compatibility)
so swapping either model file never breaks the API contract.

The v2 extraction below is a line-locked copy of ml/features_v2.py;
parity is enforced by backend/tests/test_phishing_service_v2.py.
"""

import logging
import re
from urllib.parse import urlparse

import joblib


LOGGER = logging.getLogger(__name__)

# ---------------------------------------------------------------
# v2 feature schema (ORDER IS CONTRACT - must match ml/features_v2.py)
# ---------------------------------------------------------------

EXPECTED_FEATURE_NAMES_V2 = [
    "domain_length",
    "rd_length",
    "domain_dot_count",
    "domain_hyphen_count",
    "domain_digit_count",
    "is_ip_address",
    "subdomain_depth",
    "tld_length",
    "tld_is_suspicious",
    "domain_has_punycode",
    "url_length",
    "path_length",
    "query_length",
    "url_hyphen_count",
    "url_digit_count",
    "slash_count",
    "question_count",
    "equal_count",
    "ampersand_count",
    "percent_count",
    "at_count",
    "is_https",
    "suspicious_keyword_count",
    "has_double_dot",
]

# ---------------------------------------------------------------
# v1 legacy feature schema (kept for rollback compatibility)
# ---------------------------------------------------------------

EXPECTED_FEATURE_NAMES_V1 = [
    "url_length",
    "hostname_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "question_count",
    "equal_count",
    "ampersand_count",
    "percent_count",
    "digit_count",
    "letter_count",
    "slash_count",
    "is_ip_address",
    "is_https",
    "suspicious_keyword_count",
    "has_at_symbol",
    "has_double_dot",
    "subdomain_count",
    "dot_count_without_protocol",
]

DEFAULT_SUSPICIOUS_TLDS = {
    "tk", "xyz", "top", "gq", "cf", "ml", "ga", "buzz", "click", "work",
    "link", "info", "live", "rest", "country", "kim", "stream", "gdn",
    "mom", "party", "science", "men", "date", "faith", "zip", "review",
    "loan", "download", "racing", "win", "bid", "cam", "quest", "cfd",
    "sbs", "icu", "monster", "lol", "pw",
}

SECOND_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.jp", "ne.jp", "or.jp",
    "com.au", "net.au", "org.au", "com.br", "com.cn", "com.mx", "co.in",
    "co.nz", "com.sg", "com.tr", "co.kr", "com.tw", "com.hk", "co.za",
    "com.ar", "com.pk", "com.ph", "com.my", "com.vn", "co.il", "com.sa",
    "com.eg", "com.ng", "com.gh", "co.ke",
}


class ModelUnavailableError(RuntimeError):
    pass


class InvalidURLError(ValueError):
    pass


def _strip_www(hostname: str) -> str:
    h = (hostname or "").lower()
    if h.startswith("www."):
        h = h[4:]
    return h


def _registrable_domain(hostname: str) -> str:
    h = _strip_www(hostname)
    parts = h.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL_TLDS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


def _is_ip_address(hostname: str) -> int:
    if not hostname:
        return 0
    parts = hostname.split(".")
    return int(len(parts) == 4 and all(part.isdigit() for part in parts))


def _extract_features_v2(url: str, keywords, suspicious_tlds) -> list:
    url = str(url).strip()
    parsed = urlparse(url)
    raw_host = parsed.hostname or ""
    host = _strip_www(raw_host)
    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = url.lower()

    rd = _registrable_domain(raw_host)
    tld = rd.rsplit(".", 1)[-1] if "." in rd else rd

    domain_digits = sum(c.isdigit() for c in host)
    url_digits = sum(c.isdigit() for c in url)
    keyword_count = sum(k in url_lower for k in keywords)

    return [
        len(host),
        len(rd),
        host.count("."),
        host.count("-"),
        domain_digits,
        _is_ip_address(raw_host),
        max(0, len(host.split(".")) - len(rd.split("."))),
        len(tld),
        int(tld in suspicious_tlds),
        int("xn--" in host),
        len(url),
        len(path),
        len(query),
        url.count("-"),
        url_digits,
        url.count("/"),
        url.count("?"),
        url.count("="),
        url.count("&"),
        url.count("%"),
        url.count("@"),
        int(parsed.scheme.lower() == "https"),
        keyword_count,
        int(".." in url),
    ]


def _extract_features_v1(url: str, keywords) -> list:
    url = str(url).strip()
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = url.lower()
    url_without_protocol = re.sub(r"^https?://", "", url_lower)
    digits = sum(character.isdigit() for character in url)
    letters = sum(character.isalpha() for character in url)
    suspicious_keyword_count = sum(
        keyword in url_lower for keyword in keywords
    )

    return [
        len(url),
        len(hostname),
        len(path),
        len(query),
        hostname.count("."),
        hostname.count("-"),
        url.count("@"),
        url.count("?"),
        url.count("="),
        url.count("&"),
        url.count("%"),
        digits,
        letters,
        url.count("/"),
        _is_ip_address(hostname),
        int(parsed.scheme.lower() == "https"),
        suspicious_keyword_count,
        int("@" in url),
        int(".." in url),
        len(hostname.split(".")),
        url_without_protocol.count("."),
    ]


class PhishingService:
    def __init__(self, model_path):
        self.model = None
        self.feature_names = []
        self.suspicious_keywords = []
        self.suspicious_tlds = DEFAULT_SUSPICIOUS_TLDS
        self.schema_version = None
        self.status = "unavailable"
        self.error = None

        try:
            package = joblib.load(model_path)
            feature_names = package.get("feature_names", [])

            if feature_names == EXPECTED_FEATURE_NAMES_V2:
                self.schema_version = package.get("schema_version", 2)
            elif feature_names == EXPECTED_FEATURE_NAMES_V1:
                self.schema_version = 1
            else:
                raise ValueError(
                    "saved phishing model feature names do not match any "
                    "known schema"
                )

            self.model = package["model"]
            self.feature_names = feature_names
            self.suspicious_keywords = package.get(
                "suspicious_keywords", []
            )
            if self.schema_version >= 2:
                self.suspicious_tlds = set(
                    package.get("suspicious_tlds", DEFAULT_SUSPICIOUS_TLDS)
                )
            self.status = "loaded"
        except Exception as error:
            self.error = str(error)
            LOGGER.exception(
                "Unable to load phishing model from %s", model_path
            )

    # -----------------------------------------------------------
    # URL normalization (unchanged public behavior)
    # -----------------------------------------------------------

    def normalize_url(self, url: str) -> str:
        normalized = url.strip()
        if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", normalized):
            normalized = "https://" + normalized

        if any(character.isspace() for character in normalized):
            raise InvalidURLError("URL must not contain whitespace")

        try:
            parsed = urlparse(normalized)
            hostname = parsed.hostname
        except ValueError as error:
            raise InvalidURLError("URL is malformed") from error

        if parsed.scheme.lower() not in {"http", "https"} or not hostname:
            raise InvalidURLError(
                "URL must use HTTP or HTTPS and include a hostname"
            )

        return normalized

    # -----------------------------------------------------------
    # Feature extraction (dispatches on loaded schema)
    # -----------------------------------------------------------

    def extract_features(self, url: str) -> list:
        if self.schema_version >= 2:
            return _extract_features_v2(
                url, self.suspicious_keywords, self.suspicious_tlds
            )
        return _extract_features_v1(url, self.suspicious_keywords)

    # -----------------------------------------------------------
    # Security indicators (unchanged public behavior)
    # -----------------------------------------------------------

    def get_security_indicators(self, url: str) -> list[str]:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        indicators = []

        if parsed.scheme.lower() != "https":
            indicators.append("Website does not use HTTPS")
        if _is_ip_address(hostname):
            indicators.append(
                "URL uses an IP address instead of a domain name"
            )

        found_keywords = [
            keyword for keyword in self.suspicious_keywords
            if keyword in url.lower()
        ]
        if found_keywords:
            indicators.append(
                "URL contains suspicious keywords: "
                + ", ".join(found_keywords)
            )
        if hostname.count("-") >= 3:
            indicators.append("Domain contains multiple hyphens")
        if not _is_ip_address(hostname) and hostname.count(".") >= 3:
            indicators.append(
                "Domain contains an unusually high number of subdomains"
            )
        if "%" in url:
            indicators.append("URL contains encoded characters")
        if "@" in url:
            indicators.append("URL contains '@' symbol")
        if len(url) > 100:
            indicators.append("URL is unusually long")

        return indicators

    # -----------------------------------------------------------
    # Analysis (response shape unchanged)
    # -----------------------------------------------------------

    def analyze(self, url: str) -> dict:
        if self.model is None:
            raise ModelUnavailableError("Phishing model is unavailable")

        features = self.extract_features(url)
        prediction = self.model.predict([features])[0]
        probabilities = self.model.predict_proba([features])[0]
        phishing_probability = 0.0
        legitimate_probability = 0.0

        for class_value, probability in zip(
            self.model.classes_, probabilities
        ):
            if int(class_value) == 0:
                phishing_probability = float(probability)
            elif int(class_value) == 1:
                legitimate_probability = float(probability)

        risk_score = max(0, min(round(phishing_probability * 100), 100))
        if risk_score >= 70:
            risk_level = "HIGH"
            verdict = "Potential Phishing URL"
        elif risk_score >= 31:
            risk_level = "MEDIUM"
            verdict = "Suspicious URL"
        else:
            risk_level = "LOW"
            verdict = "Likely Safe URL"

        engine = (
            "Random Forest ML Model (calibrated, representation-invariant)"
            if (self.schema_version or 1) >= 2
            else "Random Forest ML Model"
        )

        return {
            "url": url,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "verdict": verdict,
            "ml_confidence": round(
                max(phishing_probability, legitimate_probability) * 100, 2
            ),
            "phishing_probability": round(phishing_probability * 100, 2),
            "legitimate_probability": round(legitimate_probability * 100, 2),
            "detection_engine": engine,
            "security_indicators": self.get_security_indicators(url),
            "feature_count": len(features),
        }