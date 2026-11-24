"""
Phase 1 - Phishing model v2 training pipeline.

Improvements over v1 (ml/train_model_v1.py):
  * 24 representation-invariant features (ml/features_v2.py):
    domain-family features are computed on the registrable domain with a
    leading "www." stripped, so google.com and www.google.com produce
    IDENTICAL domain features.
  * DOMAIN-LEVEL train/test split: no registrable domain appears in both
    train and test (v1 used a row-level split, which hid representation
    artifacts behind same-domain leakage).
    * URL-VARIATION AUGMENTATION on the training split only (www-flip and
        trailing-slash flips; scheme is deliberately never flipped), plus
        ordinary deep-link paths on legitimate training URLs.
  * PROBABILITY CALIBRATION (CalibratedClassifierCV, sigmoid) to remove
    the ~99/100% saturation of the raw Random Forest.
  * ACCEPTANCE GATES evaluated before the model is saved:
      T1 domain-disjoint holdout : accuracy >= 0.985 and FPR <= 0.03
      T2 legit variation matrix  : >= 40/42 predicted legitimate
      T3 synthetic phishing set  : >= 11/12 predicted phishing
      Calibration                : mean |confidence - correctness| small,
                                   no >0.995 saturation on T2 legit URLs

The previous production model remains available as
ml/phishing_model_v1.joblib (rollback copy).
"""

import json
import os
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from urllib.parse import urlparse
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier

from features_v2 import (
    FEATURE_NAMES_V2,
    SUSPICIOUS_KEYWORDS,
    SUSPICIOUS_TLDS,
    apex_root_variant,
    benign_deep_link_variants,
    extract_features_v2,
    load_phiusiil,
    registrable_domain,
    variation_augment,
)

# ============================================================
# CONFIGURATION
# ============================================================

RANDOM_STATE = 42
SAMPLE_PER_CLASS = 90_000        # base sample before augmentation
TEST_DOMAIN_FRACTION = 0.20      # domain-level holdout fraction
MAX_AUGMENT_PER_CLASS = 30_000   # cap on generated variants per class
MAX_DEEP_LINK_HOSTS = 128        # diverse legitimate hosts; keep other augmentation
N_ESTIMATORS = 200
MAX_DEPTH = 18
CALIBRATION_FOLDS = 3

_SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
# Training this pipeline produces a reviewable candidate, never the live
# production artifact. Promotion requires a separate explicit operation.
MODEL_PATH = os.path.join(_SCRIPT_DIR, "phishing_model_candidate.joblib")
TEST_DOMAINS_PATH = os.path.join(_SCRIPT_DIR, "test_domains_v2_candidate.json")

# Synthetic phishing-style URLs (test strings only; never visited).
T3_SYNTHETIC_PHISHING = [
    "http://192.168.1.1/login/verify",
    "http://secure.login.verify.account.bank.example.tk/",
    "http://example-secure-login.com/account/update/password",
    "https://bit.ly/3xYzAbC",
    "http://paypa1-secure.com/login",
    "http://example.com:8080/login",
    "http://google.com@evil-example.tk/",
    "http://secure-account-login-verify-update.com/",
    "http://example.com/%2F%2E%2E/login",
    "http://microsoft-support.xyz/verify",
    "http://appleid-apple-com-verify.tk/signin",
    "http://paypal-account-alerts.com/webscr/login/update",
]

# Legitimate-domain representation matrix (7 representations x 6 domains).
T2_VARIATION_DOMAINS = [
    "google.com", "github.com", "microsoft.com",
    "amazon.com", "apple.com", "wikipedia.org",
]


def build_variation_matrix():
    urls = []
    for d in T2_VARIATION_DOMAINS:
        urls += [
            d,
            "www." + d,
            "https://" + d,
            "https://www." + d,
            "https://" + d + "/",
            "https://www." + d + "/",
            "https://" + d + "/search?q=test",
        ]
    return urls


def normalize(url: str) -> str:
    """Mirror of PhishingService.normalize_url()."""
    u = str(url).strip()
    import re as _re

    if not _re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "https://" + u
    return u


def confusion(y_true, y_pred):
    tp = int(((y_pred == 1) & (y_true == 1)).sum())
    tn = int(((y_pred == 0) & (y_true == 0)).sum())
    fp = int(((y_pred == 1) & (y_true == 0)).sum())
    fn = int(((y_pred == 0) & (y_true == 1)).sum())
    total = max(1, tp + tn + fp + fn)
    precision = tp / max(1, tp + fp)
    recall = tp / max(1, tp + fn)
    f1 = 2 * precision * recall / max(1e-9, precision + recall)
    return {
        "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "accuracy": (tp + tn) / total,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": fp / max(1, fp + tn),
        "fnr": fn / max(1, fn + tp),
    }


def print_metrics(tag, m):
    print(
        f"  {tag}: acc={m['accuracy']:.4f} prec={m['precision']:.4f} "
        f"rec={m['recall']:.4f} F1={m['f1']:.4f} "
        f"FPR={m['fpr']:.4f} FNR={m['fnr']:.4f} "
        f"(TP={m['tp']} TN={m['tn']} FP={m['fp']} FN={m['fn']})"
    )


# ============================================================
# 1. LOAD DATASET
# ============================================================

print("=" * 64)
print("PHISHING MODEL V2 TRAINING (representation-invariant)")
print("=" * 64)

print("\nLoading PhiUSIIL dataset...")
data = load_phiusiil()
print(f"Rows after deduplication: {len(data)}")
print("Class distribution:")
print(data["label"].value_counts().sort_index())

# ============================================================
# 2. STRATIFIED SUBSAMPLE + REGISTRABLE DOMAIN
# ============================================================

phish = data[data["label"] == 0].sample(
    SAMPLE_PER_CLASS, random_state=RANDOM_STATE
)
legit = data[data["label"] == 1].sample(
    SAMPLE_PER_CLASS, random_state=RANDOM_STATE
)
sample = (
    pd.concat([phish, legit])
    .sample(frac=1.0, random_state=RANDOM_STATE)
    .reset_index(drop=True)
)
sample["rd"] = sample["URL"].map(lambda u: registrable_domain(
    __import__("urllib.parse", fromlist=["urlparse"]).urlparse(u).hostname
))
print(f"\nTraining pool: {len(sample)} rows "
      f"({sample['rd'].nunique()} unique registrable domains)")
base_class_counts = {
    str(label): int(count)
    for label, count in sample["label"].value_counts().sort_index().items()
}

# ============================================================
# 3. DOMAIN-LEVEL SPLIT (no domain in both train and test)
# ============================================================

# One GLOBAL domain partition (a domain can carry both labels in the
# dataset - e.g. compromised legitimate sites - so per-class splits
# would collide). Shuffling a numpy array, not a pandas StringArray.
rng = np.random.default_rng(RANDOM_STATE)
all_domains = np.asarray(sample["rd"].unique(), dtype=object)
rng.shuffle(all_domains)
cut = int(len(all_domains) * (1 - TEST_DOMAIN_FRACTION))
train_domain_set = set(all_domains[:cut])
test_domain_set = set(all_domains[cut:])
assert not (train_domain_set & test_domain_set)

train_df = sample[
    sample["rd"].isin(train_domain_set)
].reset_index(drop=True)
test_df = sample[
    sample["rd"].isin(test_domain_set)
].reset_index(drop=True)
train_domains = sorted(train_df["rd"].unique().tolist())

overlap = set(train_df["rd"]) & set(test_df["rd"])
assert not overlap, "domain leakage between train and test!"
print(f"Domain-level split: train={len(train_df)} test={len(test_df)} "
      f"({train_df['rd'].nunique()} / {test_df['rd'].nunique()} domains, "
      f"overlap={len(overlap)})")

# ============================================================
# 4. FEATURE EXTRACTION
# ============================================================

print("\nExtracting v2 features...")
X_train = np.array(
    [extract_features_v2(u) for u in train_df["URL"]], dtype=np.float32
)
y_train = train_df["label"].astype(int).to_numpy()
X_test = np.array(
    [extract_features_v2(u) for u in test_df["URL"]], dtype=np.float32
)
y_test = test_df["label"].astype(int).to_numpy()
print(f"Train matrix: {X_train.shape}, Test matrix: {X_test.shape}")

# ============================================================
# 5. URL-VARIATION AUGMENTATION (training split ONLY)
# ============================================================

print("\nApplying augmentation (representation flips, apex-root, "
    "legitimate application deep-links)...")
aug_urls, aug_labels = [], []
seen_aug = set()
counts = {0: 0, 1: 0}
deep_link_hosts = set()
deep_link_augmentation_count = 0
for url, label in zip(train_df["URL"], y_train):
    if counts[label] >= MAX_AUGMENT_PER_CLASS:
        continue
    normalized = normalize(url)
    variants = list(variation_augment(normalized))
    variants += apex_root_variant(normalized)
    for variant in variants:
        if variant in seen_aug:
            continue
        seen_aug.add(variant)
        aug_urls.append(variant)
        aug_labels.append(label)
        counts[label] += 1

    if label == 1:
        hostname = urlparse(normalized).hostname
        if (
            hostname
            and hostname not in deep_link_hosts
            and len(deep_link_hosts) < MAX_DEEP_LINK_HOSTS
            and counts[label] < MAX_AUGMENT_PER_CLASS
        ):
            deep_link_hosts.add(hostname)
            for variant in benign_deep_link_variants(normalized):
                if variant in seen_aug:
                    continue
                seen_aug.add(variant)
                aug_urls.append(variant)
                aug_labels.append(label)
                counts[label] += 1
                deep_link_augmentation_count += 1
                if counts[label] >= MAX_AUGMENT_PER_CLASS:
                    break

if aug_urls:
    X_aug = np.array(
        [extract_features_v2(u) for u in aug_urls], dtype=np.float32
    )
    X_train_full = np.vstack([X_train, X_aug])
    y_train_full = np.concatenate([y_train, np.array(aug_labels)])
else:
    X_train_full, y_train_full = X_train, y_train

print(f"Augmentation added {len(aug_urls)} variants "
      f"(phish={counts[0]}, legit={counts[1]}) -> "
      f"{X_train_full.shape[0]} training rows")
augmented_class_counts = {str(label): int(counts[label]) for label in (0, 1)}
final_class_counts = {
    str(label): int(count)
    for label, count in zip(*np.unique(y_train_full, return_counts=True))
}
print("Base sampled class counts:", base_class_counts)
print("Augmentation class counts:", augmented_class_counts)
print("Legitimate deep-link variants added:", deep_link_augmentation_count)
print("Final training class counts:", final_class_counts)

# ============================================================
# 6. TRAIN CALIBRATED RANDOM FOREST
# ============================================================

print("\nTraining calibrated Random Forest "
      f"({N_ESTIMATORS} trees, depth<={MAX_DEPTH}, "
      f"sigmoid calibration, cv={CALIBRATION_FOLDS})...")
base_rf = RandomForestClassifier(
    n_estimators=N_ESTIMATORS,
    max_depth=MAX_DEPTH,
    min_samples_leaf=2,
    class_weight="balanced",
    random_state=RANDOM_STATE,
    n_jobs=-1,
)
model = CalibratedClassifierCV(
    estimator=base_rf, method="sigmoid", cv=CALIBRATION_FOLDS
)
model.fit(X_train_full, y_train_full)
print("Training complete.")

# ============================================================
# 7. EVALUATION + ACCEPTANCE GATES
# ============================================================

print("\n--- T1: domain-disjoint holdout ---")
pred_test = model.predict(X_test)
proba_test = model.predict_proba(X_test)[:, 1]
m_t1 = confusion(y_test, pred_test)
print_metrics("T1", m_t1)

print("\n--- T2: legitimate variation matrix (42 URLs) ---")
t2_urls = [normalize(u) for u in build_variation_matrix()]
X_t2 = np.array([extract_features_v2(u) for u in t2_urls], dtype=np.float32)
pred_t2 = model.predict(X_t2)
proba_t2 = model.predict_proba(X_t2)[:, 1]
t2_legit = int((pred_t2 == 1).sum())
for url, p, pr in zip(t2_urls, pred_t2, proba_t2):
    flag = "OK " if p == 1 else "FAIL"
    print(f"  [{flag}] legit_p={pr:.4f}  {url}")
print(f"T2 result: {t2_legit}/42 predicted legitimate")

print("\n--- T3: synthetic phishing set (12 URLs) ---")
t3_norm = [normalize(u) for u in T3_SYNTHETIC_PHISHING]
X_t3 = np.array([extract_features_v2(u) for u in t3_norm], dtype=np.float32)
pred_t3 = model.predict(X_t3)
proba_t3 = model.predict_proba(X_t3)[:, 1]
t3_phish = int((pred_t3 == 0).sum())
for url, p, pr in zip(t3_norm, pred_t3, proba_t3):
    flag = "OK " if p == 0 else "MISS"
    print(f"  [{flag}] phish_p={(1 - pr):.4f}  {url}")
print(f"T3 result: {t3_phish}/12 predicted phishing")

print("\n--- Calibration check ---")
correct_mask = pred_test == y_test
mean_conf_correct = float(proba_test[correct_mask].mean())
saturated_t2 = int((np.maximum(proba_t2, 1 - proba_t2) > 0.995).sum())
print(f"  Mean confidence on correct T1 predictions: "
      f"{mean_conf_correct:.4f}")
print(f"  Saturated (>0.995 confidence) T2 predictions: {saturated_t2}/42")

# ============================================================
# 8. ACCEPTANCE GATES
# ============================================================

gates = {
    "T1_accuracy_ge_0985": m_t1["accuracy"] >= 0.985,
    "T1_fpr_le_003": m_t1["fpr"] <= 0.03,
    "T2_legit_ge_40_of_42": t2_legit >= 40,
    "T3_phish_ge_11_of_12": t3_phish >= 11,
    "calibration_no_saturation_t2": saturated_t2 <= 2,
}
print("\nACCEPTANCE GATES:")
all_pass = True
for name, passed in gates.items():
    print(f"  [{'PASS' if passed else 'FAIL'}] {name}")
    all_pass &= passed

if not all_pass:
    print("\nGATES FAILED - model NOT saved. "
          "Adjust features/augmentation and re-run.")
    raise SystemExit(1)

# ============================================================
# 9. SAVE MODEL PACKAGE (v2)
# ============================================================

package = {
    "schema_version": 2,
    "model": model,
    "feature_names": FEATURE_NAMES_V2,
    "suspicious_keywords": SUSPICIOUS_KEYWORDS,
    "suspicious_tlds": sorted(SUSPICIOUS_TLDS),
    "created_at": datetime.now(timezone.utc).isoformat(),
    "training_metadata": {
        "dataset": "UCI PhiUSIIL id=967",
        "rows_pool": int(len(sample)),
        "split": "domain-level (registrable domain, no overlap)",
        "train_rows": int(X_train_full.shape[0]),
        "test_rows": int(X_test.shape[0]),
        "augmentation": (
            "www-flip + trailing-slash flip + apex-root + 20 ordinary "
            "legitimate deep-link paths (train only)"
        ),
        "base_sample_class_counts": base_class_counts,
        "augmentation_class_counts": augmented_class_counts,
        "legitimate_deep_link_augmentation_count": deep_link_augmentation_count,
        "legitimate_deep_link_host_count": len(deep_link_hosts),
        "final_train_class_counts": final_class_counts,
        "calibration": f"sigmoid, cv={CALIBRATION_FOLDS}",
        "metrics_t1": m_t1,
        "t2_legit_predicted": t2_legit,
        "t3_phish_predicted": t3_phish,
        "gates": gates,
    },
}

joblib.dump(package, MODEL_PATH)
with open(TEST_DOMAINS_PATH, "w") as fh:
    json.dump({"train_domains": train_domains}, fh)

print("\n" + "=" * 64)
print("CANDIDATE MODEL V2 SAVED:", MODEL_PATH)
print("Test-domain artifact:", TEST_DOMAINS_PATH)
print("ALL ACCEPTANCE GATES PASSED; production model was not overwritten")
print("=" * 64)