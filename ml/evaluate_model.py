"""
Phase 1 - Standalone evaluation for the production phishing model.

Evaluates ml/phishing_model.joblib on three labelled test sets:

  T1  domain-disjoint holdout  - fresh PhiUSIIL rows drawn ONLY from the
      test domains recorded in ml/test_domains_v2.json (guaranteed to be
      disjoint from the model's training domains).
  T2  legitimate variation matrix - 7 representations x 6 well-known
      domains, all labelled legitimate.
  T3  synthetic phishing-style URLs - labelled phishing.

Prints TP/TN/FP/FN, accuracy, precision, recall, F1, FPR, FNR and the
Phase-1 acceptance gates. If ml/phishing_model_v1.joblib exists, the
same T2/T3 sets are run through v1 for a side-by-side comparison.

Usage:  python evaluate_model.py
"""

import json
import os

import joblib
import numpy as np

from features_v2 import (
    extract_features_v2,
    load_phiusiil,
    registrable_domain,
)

MODEL_PATH = "ml/phishing_model.joblib"
V1_MODEL_PATH = "ml/phishing_model_v1.joblib"
TEST_DOMAINS_PATH = "ml/test_domains_v2.json"
EVAL_ROWS_PER_CLASS = 8_000
SEED = 2026  # different from the training seed

T2_VARIATION_DOMAINS = [
    "google.com", "github.com", "microsoft.com",
    "amazon.com", "apple.com", "wikipedia.org",
]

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


def normalize(url: str) -> str:
    import re

    u = str(url).strip()
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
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
        "precision": precision, "recall": recall, "f1": f1,
        "fpr": fp / max(1, fp + tn), "fnr": fn / max(1, fn + tp),
    }


def show(tag, m):
    print(f"  {tag}: acc={m['accuracy']:.4f} prec={m['precision']:.4f} "
          f"rec={m['recall']:.4f} F1={m['f1']:.4f} "
          f"FPR={m['fpr']:.4f} FNR={m['fnr']:.4f} "
          f"(TP={m['tp']} TN={m['tn']} FP={m['fp']} FN={m['fn']})")


def variation_matrix():
    urls = []
    for d in T2_VARIATION_DOMAINS:
        urls += [
            d, "www." + d,
            "https://" + d, "https://www." + d,
            "https://" + d + "/", "https://www." + d + "/",
            "https://" + d + "/search?q=test",
        ]
    return [normalize(u) for u in urls]


def main():
    package = joblib.load(MODEL_PATH)
    schema = package.get("schema_version", 1)
    model = package["model"]
    print(f"Loaded {MODEL_PATH} (schema_version={schema}, "
          f"features={len(package['feature_names'])})")

    if schema != 2:
        print("NOTE: production model is not v2; T1 requires the v2 "
              "test-domain artifact and will be skipped.")

    # ---------------- T2: variation matrix ----------------
    t2_urls = variation_matrix()

    def featurize(urls):
        if schema == 2:
            return np.array(
                [extract_features_v2(u) for u in urls], dtype=np.float32
            )
        # NOTE: never import train_model_v1 - it is a script whose
        # import would retrain and overwrite the production model.
        return np.array([extract_features_v1_legacy(u) for u in urls],
                        dtype=np.float32)

    X_t2 = featurize(t2_urls)
    pred_t2 = model.predict(X_t2)
    proba_t2 = model.predict_proba(X_t2)[:, 1]
    t2_legit = int((pred_t2 == 1).sum())
    print()
    print("--- T2: legitimate variation matrix ---")
    for url, p, pr in zip(t2_urls, pred_t2, proba_t2):
        print(f"  [{'OK ' if p == 1 else 'FAIL'}] "
              f"legit_p={pr:.4f}  {url}")
    print(f"T2: {t2_legit}/42 predicted legitimate")

    # ---------------- T3: synthetic phishing ----------------
    t3_urls = [normalize(u) for u in T3_SYNTHETIC_PHISHING]
    X_t3 = featurize(t3_urls)
    pred_t3 = model.predict(X_t3)
    proba_t3 = model.predict_proba(X_t3)[:, 1]
    t3_phish = int((pred_t3 == 0).sum())
    print()
    print("--- T3: synthetic phishing set ---")
    for url, p, pr in zip(t3_urls, pred_t3, proba_t3):
        print(f"  [{'OK ' if p == 0 else 'MISS'}] "
              f"phish_p={(1 - pr):.4f}  {url}")
    print(f"T3: {t3_phish}/12 predicted phishing")

    # ---------------- T1: domain-disjoint holdout ----------------
    m_t1 = None
    if schema == 2 and os.path.exists(TEST_DOMAINS_PATH):
        with open(TEST_DOMAINS_PATH) as fh:
            train_domains = set(json.load(fh)["train_domains"])
        data = load_phiusiil()
        data["rd"] = data["URL"].map(
            lambda u: registrable_domain(__import__(
                "urllib.parse", fromlist=["urlparse"]
            ).urlparse(u).hostname)
        )
        heldout = data[
            (~data["rd"].isin(train_domains)) & (data["rd"] != "")
        ]
        phish = heldout[heldout["label"] == 0].sample(
            EVAL_ROWS_PER_CLASS, random_state=SEED
        )
        legit = heldout[heldout["label"] == 1].sample(
            EVAL_ROWS_PER_CLASS, random_state=SEED
        )
        eval_df = (
            pd_concat(phish, legit)
            .sample(frac=1.0, random_state=SEED)
            .reset_index(drop=True)
        )
        X_t1 = np.array(
            [extract_features_v2(u) for u in eval_df["URL"]],
            dtype=np.float32,
        )
        y_t1 = eval_df["label"].astype(int).to_numpy()
        pred_t1 = model.predict(X_t1)
        proba_t1 = model.predict_proba(X_t1)[:, 1]
        m_t1 = confusion(y_t1, pred_t1)
        print()
        print(f"--- T1: domain-disjoint holdout "
              f"({len(y_t1)} rows, unseen domains only) ---")
        show("T1", m_t1)
        saturated_clean = int(
            (proba_t1[(pred_t1 == 1) & (y_t1 == 1)] > 0.995).sum()
        )
        print(f"  Saturated (>0.995) confident-correct legit predictions: "
              f"{saturated_clean}")
    elif schema != 2:
        print()
        print("--- T1 skipped (model is not schema v2) ---")

    # ---------------- v1 comparison ----------------
    if os.path.exists(V1_MODEL_PATH):
        v1 = joblib.load(V1_MODEL_PATH)["model"]

        def featurize_v1(urls):
            return np.array(
                [extract_features_v1_legacy(u) for u in urls],
                dtype=np.float32,
            )

        Xv = featurize_v1(t2_urls)
        v1_t2 = int((v1.predict(Xv) == 1).sum())
        Xp = featurize_v1(t3_urls)
        v1_t3 = int((v1.predict(Xp) == 0).sum())
        print()
        print("--- v1 (rollback copy) comparison ---")
        print(f"  v1 T2: {v1_t2}/42 predicted legitimate")
        print(f"  v1 T3: {v1_t3}/12 predicted phishing")

    # ---------------- acceptance gates ----------------
    print()
    print("ACCEPTANCE GATES:")
    gates = {
        "T2_legit_ge_40_of_42": t2_legit >= 40,
        "T3_phish_ge_11_of_12": t3_phish >= 11,
    }
    if m_t1 is not None:
        gates["T1_accuracy_ge_0985"] = m_t1["accuracy"] >= 0.985
        gates["T1_fpr_le_003"] = m_t1["fpr"] <= 0.03
    all_pass = True
    for name, passed in gates.items():
        print(f"  [{'PASS' if passed else 'FAIL'}] {name}")
        all_pass &= passed
    print()
    print("OVERALL:", "ALL GATES PASS" if all_pass else "GATES FAILED")


def pd_concat(a, b):
    import pandas as pd

    return pd.concat([a, b])


def extract_features_v1_legacy(url):
    """Inline copy of the v1 21-feature extractor.

    Kept here (instead of importing train_model_v1.py) because that
    file is a training SCRIPT: importing it would execute a full
    retrain and overwrite the production model file.
    """
    import re
    from urllib.parse import urlparse

    url = str(url).strip()
    parsed = urlparse(url)
    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = url.lower()
    url_without_protocol = re.sub(r"^https?://", "", url_lower)
    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)
    keywords = [
        "login", "verify", "verification", "secure", "account", "update",
        "password", "bank", "signin", "confirm", "wallet", "payment",
        "crypto", "billing", "authorize",
    ]
    keyword_count = sum(k in url_lower for k in keywords)
    parts = hostname.split(".")
    is_ip = int(len(parts) == 4 and all(p.isdigit() for p in parts))
    return [
        len(url), len(hostname), len(path), len(query),
        hostname.count("."), hostname.count("-"),
        url.count("@"), url.count("?"), url.count("="),
        url.count("&"), url.count("%"),
        digits, letters, url.count("/"),
        is_ip, int(parsed.scheme.lower() == "https"),
        keyword_count, int("@" in url), int(".." in url),
        len(parts), url_without_protocol.count("."),
    ]


if __name__ == "__main__":
    main()