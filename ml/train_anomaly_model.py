import os
import joblib
import numpy as np
import pandas as pd

from sklearn.ensemble import IsolationForest


# ============================================================
# AI CYBERSECURITY COPILOT
# ANOMALY DETECTION MODEL TRAINING
# ============================================================

print("=" * 70)
print("AI CYBERSECURITY COPILOT")
print("User Behavior Anomaly Detection Model Training")
print("=" * 70)


# ============================================================
# 1. CONFIGURATION
# ============================================================

RANDOM_STATE = 42
NORMAL_SAMPLES = 10000

MODEL_PATH = "ml/anomaly_model.joblib"


# ============================================================
# 2. FEATURE DEFINITIONS
# ============================================================

FEATURE_NAMES = [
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


# ============================================================
# 3. GENERATE NORMAL USER BEHAVIOR
# ============================================================

print("\nGenerating normal user behavior data...")

rng = np.random.default_rng(RANDOM_STATE)

normal_data = pd.DataFrame({
    # Normal users generally log in during daytime/evening
    "login_hour": np.clip(
        rng.normal(14, 4, NORMAL_SAMPLES),
        6,
        23
    ),

    # Normal login frequency
    "login_frequency": np.clip(
        rng.poisson(3, NORMAL_SAMPLES),
        1,
        10
    ),

    # Usually very few failed logins
    "failed_login_attempts": np.clip(
        rng.poisson(0.5, NORMAL_SAMPLES),
        0,
        4
    ),

    # Normal session duration
    "session_duration_minutes": np.clip(
        rng.normal(35, 15, NORMAL_SAMPLES),
        5,
        120
    ),

    # Normal number of resources accessed
    "resources_accessed": np.clip(
        rng.normal(12, 6, NORMAL_SAMPLES),
        1,
        40
    ),

    # Normal data transfer
    "data_transfer_mb": np.clip(
        rng.lognormal(
            mean=np.log(20),
            sigma=0.5,
            size=NORMAL_SAMPLES
        ),
        1,
        150
    ),

    # Normal request frequency
    "request_frequency": np.clip(
        rng.normal(20, 8, NORMAL_SAMPLES),
        1,
        60
    ),

    # New device is relatively uncommon
    "new_device": rng.binomial(
        1,
        0.08,
        NORMAL_SAMPLES
    ),

    # New location is relatively uncommon
    "new_location": rng.binomial(
        1,
        0.05,
        NORMAL_SAMPLES
    ),
})


print(
    f"Generated {len(normal_data)} normal behavior records."
)


# ============================================================
# 4. PREPARE TRAINING DATA
# ============================================================

X_train = normal_data[
    FEATURE_NAMES
].astype(np.float32).to_numpy()

print(
    "Training feature matrix shape:",
    X_train.shape
)

print(
    "Number of behavioral features:",
    len(FEATURE_NAMES)
)


# ============================================================
# 5. TRAIN ISOLATION FOREST
# ============================================================

print("\nTraining Isolation Forest anomaly detection model...")
print("This may take a little while.")

model = IsolationForest(
    n_estimators=300,
    contamination=0.05,
    max_samples="auto",
    random_state=RANDOM_STATE,
    n_jobs=-1
)

model.fit(X_train)

print("Anomaly detection model training completed.")


# ============================================================
# 6. SANITY TEST - NORMAL BEHAVIOR
# ============================================================

print("\n" + "=" * 70)
print("SANITY TEST")
print("=" * 70)

normal_test = np.array([
    [
        14,     # login hour
        3,      # login frequency
        0,      # failed login attempts
        35,     # session duration
        12,     # resources accessed
        20,     # data transfer MB
        20,     # request frequency
        0,      # new device
        0       # new location
    ]
], dtype=np.float32)

normal_prediction = model.predict(normal_test)[0]
normal_score = model.decision_function(normal_test)[0]

print("\nNormal behavior test:")
print("Prediction:", "NORMAL" if normal_prediction == 1 else "ANOMALY")
print(f"Anomaly score: {normal_score:.4f}")


# ============================================================
# 7. SANITY TEST - SUSPICIOUS BEHAVIOR
# ============================================================

suspicious_test = np.array([
    [
        2,      # login hour - unusual
        25,     # login frequency - very high
        12,     # failed login attempts - very high
        180,    # session duration - unusual
        150,    # resources accessed - very high
        1500,   # data transfer MB - very high
        200,    # request frequency - very high
        1,      # new device
        1       # new location
    ]
], dtype=np.float32)

suspicious_prediction = model.predict(
    suspicious_test
)[0]

suspicious_score = model.decision_function(
    suspicious_test
)[0]

print("\nSuspicious behavior test:")
print(
    "Prediction:",
    "NORMAL"
    if suspicious_prediction == 1
    else "ANOMALY"
)

print(
    f"Anomaly score: {suspicious_score:.4f}"
)


# ============================================================
# 8. MODEL INFORMATION
# ============================================================

model_package = {
    "model": model,
    "feature_names": FEATURE_NAMES,
    "model_type": "Isolation Forest",
    "contamination": 0.05,
}


# ============================================================
# 9. SAVE MODEL
# ============================================================

os.makedirs(
    os.path.dirname(MODEL_PATH),
    exist_ok=True
)

joblib.dump(
    model_package,
    MODEL_PATH
)


# ============================================================
# 10. COMPLETION MESSAGE
# ============================================================

print("\n" + "=" * 70)
print("ANOMALY MODEL SAVED SUCCESSFULLY")
print("=" * 70)

print(
    f"\nSaved to: {MODEL_PATH}"
)

print(
    "\nFeatures used:"
)

for index, feature in enumerate(FEATURE_NAMES, start=1):
    print(
        f"{index:2d}. {feature}"
    )

print(
    "\nAnomaly detection training process completed successfully."
)

print("=" * 70)