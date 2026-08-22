import logging
import re
from urllib.parse import urlparse

import joblib


LOGGER = logging.getLogger(__name__)

EXPECTED_FEATURE_NAMES = [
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


class ModelUnavailableError(RuntimeError):
    pass


class InvalidURLError(ValueError):
    pass


class PhishingService:
    def __init__(self, model_path):
        self.model = None
        self.feature_names = []
        self.suspicious_keywords = []
        self.status = "unavailable"
        self.error = None

        try:
            package = joblib.load(model_path)
            feature_names = package.get("feature_names", [])
            if feature_names != EXPECTED_FEATURE_NAMES:
                raise ValueError("saved phishing model feature names do not match training")

            self.model = package["model"]
            self.feature_names = feature_names
            self.suspicious_keywords = package.get("suspicious_keywords", [])
            self.status = "loaded"
        except Exception as error:
            self.error = str(error)
            LOGGER.exception("Unable to load phishing model from %s", model_path)

    @staticmethod
    def is_ip_address(hostname: str) -> int:
        if not hostname:
            return 0

        parts = hostname.split(".")
        return int(len(parts) == 4 and all(part.isdigit() for part in parts))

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
            raise InvalidURLError("URL must use HTTP or HTTPS and include a hostname")

        return normalized

    def extract_features(self, url: str) -> list[int]:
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
            keyword in url_lower for keyword in self.suspicious_keywords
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
            self.is_ip_address(hostname),
            int(parsed.scheme.lower() == "https"),
            suspicious_keyword_count,
            int("@" in url),
            int(".." in url),
            len(hostname.split(".")),
            url_without_protocol.count("."),
        ]

    def get_security_indicators(self, url: str) -> list[str]:
        parsed = urlparse(url)
        hostname = parsed.hostname or ""
        indicators = []

        if parsed.scheme.lower() != "https":
            indicators.append("Website does not use HTTPS")
        if self.is_ip_address(hostname):
            indicators.append("URL uses an IP address instead of a domain name")

        found_keywords = [
            keyword for keyword in self.suspicious_keywords if keyword in url.lower()
        ]
        if found_keywords:
            indicators.append(
                "URL contains suspicious keywords: " + ", ".join(found_keywords)
            )
        if hostname.count("-") >= 3:
            indicators.append("Domain contains multiple hyphens")
        if not self.is_ip_address(hostname) and hostname.count(".") >= 3:
            indicators.append("Domain contains an unusually high number of subdomains")
        if "%" in url:
            indicators.append("URL contains encoded characters")
        if "@" in url:
            indicators.append("URL contains '@' symbol")
        if len(url) > 100:
            indicators.append("URL is unusually long")

        return indicators

    def analyze(self, url: str) -> dict:
        if self.model is None:
            raise ModelUnavailableError("Phishing model is unavailable")

        features = self.extract_features(url)
        prediction = self.model.predict([features])[0]
        probabilities = self.model.predict_proba([features])[0]
        phishing_probability = 0.0
        legitimate_probability = 0.0

        for class_value, probability in zip(self.model.classes_, probabilities):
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

        return {
            "url": url,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "verdict": verdict,
            "ml_confidence": round(max(phishing_probability, legitimate_probability) * 100, 2),
            "phishing_probability": round(phishing_probability * 100, 2),
            "legitimate_probability": round(legitimate_probability * 100, 2),
            "detection_engine": "Random Forest ML Model",
            "security_indicators": self.get_security_indicators(url),
            "feature_count": len(features),
        }