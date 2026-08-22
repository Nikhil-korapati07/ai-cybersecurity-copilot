import logging

import joblib


LOGGER = logging.getLogger(__name__)

EXPECTED_FEATURE_NAMES = [
    "login_hour",
    "login_frequency",
    "failed_login_attempts",
    "session_duration_minutes",
    "resources_accessed",
    "data_transfer_mb",
    "request_frequency",
    "new_device",
    "new_location",
]


class AnomalyModelUnavailableError(RuntimeError):
    pass


class AnomalyService:
    def __init__(self, model_path):
        self.model = None
        self.feature_names = []
        self.status = "unavailable"
        self.error = None

        try:
            package = joblib.load(model_path)
            feature_names = package.get("feature_names", [])
            if feature_names != EXPECTED_FEATURE_NAMES:
                raise ValueError("saved anomaly model feature names do not match training")

            self.model = package["model"]
            self.feature_names = feature_names
            self.status = "loaded"
        except Exception as error:
            self.error = str(error)
            LOGGER.exception("Unable to load anomaly model from %s", model_path)

    def analyze(self, data) -> dict:
        if self.model is None:
            raise AnomalyModelUnavailableError("Anomaly model is unavailable")

        features = [
            data.login_hour,
            data.login_frequency,
            data.failed_login_attempts,
            data.session_duration_minutes,
            data.resources_accessed,
            data.data_transfer_mb,
            data.request_frequency,
            data.new_device,
            data.new_location,
        ]
        prediction = self.model.predict([features])[0]
        anomaly_score = self.model.decision_function([features])[0]
        is_anomaly = bool(prediction == -1)

        return {
            "risk_level": "HIGH" if is_anomaly else "LOW",
            "verdict": (
                "Anomalous User Behavior Detected"
                if is_anomaly
                else "Normal User Behavior"
            ),
            "is_anomaly": is_anomaly,
            "anomaly_score": round(float(anomaly_score), 4),
            "detection_engine": "Isolation Forest",
            "feature_count": len(features),
            "features_analyzed": self.feature_names,
        }