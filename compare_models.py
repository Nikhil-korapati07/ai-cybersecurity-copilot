"""Compare production vs candidate vs candidate_v2 on all test sets."""
import sys, os
sys.path.insert(0, "ml")
from features_v2 import extract_features_v2, LEGITIMATE_DEEP_LINK_PATHS

import joblib
import numpy as np

MODEL_PATH = "ml/phishing_model.joblib"
CANDIDATE_PATH = "ml/phishing_model_candidate.joblib"
CANDIDATE_V2_PATH = "ml/phishing_model_candidate_v2.joblib"

LEGIT_TEST_DOMAINS = [
    "cedarworks.com", "riverstone.org", "brightfield.net",
    "northstar.io", "meadowbrook.com", "clearwater.org",
    "stonebridge.net", "willowcreek.com",
]

adversarial = [
    "http://secure-login.example.xyz/login",
    "http://account-verify.example.top/verify",
    "http://password-reset.example.work/account/password",
    "http://paypa1-login-security.example.com/auth/login",
    "http://micros0ft-account-alert.example.net/account/verify",
    "https://xn--80ak6aa92e.com/auth/login",
    "http://secure.login.verify.account.bank.example.tk/",
    "http://google.com@evil-example.tk/login",
]

synthetic_phishing = [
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

def normalize(url):
    u = str(url).strip()
    import re as _re
    if not _re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
        u = "https://" + u
    return u

t2_domains = ["google.com", "github.com", "microsoft.com", "amazon.com", "apple.com", "wikipedia.org"]
t2_urls = []
for d in t2_domains:
    for v in [d, "www."+d, "https://"+d, "https://www."+d, "https://"+d+"/", "https://www."+d+"/", "https://"+d+"/search?q=test"]:
        t2_urls.append(normalize(v))

dl_urls = []
for domain in LEGIT_TEST_DOMAINS:
    for path in LEGITIMATE_DEEP_LINK_PATHS:
        dl_urls.append(normalize(f"https://{domain}{path}"))

def analyze_package(pkg_path, label):
    pkg = joblib.load(pkg_path)
    model = pkg["model"]
    results = {}

    # T4: 160 deep-link URLs
    X_dl = np.array([extract_features_v2(u) for u in dl_urls], dtype=np.float32)
    pp_dl = model.predict_proba(X_dl)[:, 0]
    risks = np.round(pp_dl * 100).astype(int)
    results["T4_deep_links"] = {
        "low": int(np.sum(risks < 31)),
        "medium": int(np.sum((risks >= 31) & (risks < 70))),
        "high": int(np.sum(risks >= 70)),
    }
    fps = []
    for i, url in enumerate(dl_urls):
        if risks[i] >= 31:
            level = "HIGH" if risks[i] >= 70 else "MEDIUM"
            fps.append(f"  FP [{level}] risk={risks[i]} {url}")
    results["T4_fps"] = fps

    # T3: synthetic phishing
    X_t3 = np.array([extract_features_v2(normalize(u)) for u in synthetic_phishing], dtype=np.float32)
    pred_t3 = model.predict(X_t3)
    results["T3_synthetic"] = {"caught": int((pred_t3 == 0).sum()), "total": 12}

    # T5: adversarial
    X_t5 = np.array([extract_features_v2(normalize(u)) for u in adversarial], dtype=np.float32)
    pred_t5 = model.predict(X_t5)
    results["T5_adversarial"] = {"caught": int((pred_t5 == 0).sum()), "total": 8}

    # T2: variation matrix
    X_t2 = np.array([extract_features_v2(u) for u in t2_urls], dtype=np.float32)
    pred_t2 = model.predict(X_t2)
    results["T2_variation"] = {"legit": int((pred_t2 == 1).sum()), "total": 42}

    # .io breakdown
    io_urls = [u for u in dl_urls if "northstar.io" in u]
    X_io = np.array([extract_features_v2(u) for u in io_urls], dtype=np.float32)
    pp_io = model.predict_proba(X_io)[:, 0]
    r_io = np.round(pp_io * 100).astype(int)
    results["T4_io"] = {
        "low": int(np.sum(r_io < 31)), "med": int(np.sum((r_io >= 31) & (r_io < 70))),
        "high": int(np.sum(r_io >= 70)), "total": len(io_urls)
    }

    # Multi-segment breakdown
    multisegment = [p for p in LEGITIMATE_DEEP_LINK_PATHS if p.count("/") >= 2]
    ms_urls = [u for u in dl_urls if any(u.endswith(d+p) for d in LEGIT_TEST_DOMAINS for p in multisegment)]
    X_ms = np.array([extract_features_v2(u) for u in ms_urls], dtype=np.float32)
    pp_ms = model.predict_proba(X_ms)[:, 0]
    r_ms = np.round(pp_ms * 100).astype(int)
    results["T4_multisegment"] = {
        "low": int(np.sum(r_ms < 31)), "med": int(np.sum((r_ms >= 31) & (r_ms < 70))),
        "high": int(np.sum(r_ms >= 70)), "total": len(ms_urls)
    }

    print(f"\n{'='*60}")
    print(f"MODEL: {label}")
    print(f"{'='*60}")
    print(f"  T2 (42 variation):     {results['T2_variation']['legit']}/{results['T2_variation']['total']} legit")
    print(f"  T3 (12 synthetic):     {results['T3_synthetic']['caught']}/{results['T3_synthetic']['total']} detected")
    print(f"  T5 (8 adversarial):    {results['T5_adversarial']['caught']}/{results['T5_adversarial']['total']} detected")
    t4 = results["T4_deep_links"]
    print(f"  T4 (160 deep-links):   LOW={t4['low']}, MED={t4['medium']}, HIGH={t4['high']} ({t4['medium']+t4['high']} FP)")
    io = results["T4_io"]
    print(f"  .io FPs:               {io['med']+io['high']}/{io['total']} (LOW={io['low']}, MED={io['med']}, HIGH={io['high']})")
    ms = results["T4_multisegment"]
    print(f"  Multi-seg FPs:         {ms['med']+ms['high']}/{ms['total']} (LOW={ms['low']}, MED={ms['med']}, HIGH={ms['high']})")
    if fps:
        print(f"  False positives:")
        for fp in fps[:20]:
            print(f"    {fp}")
        if len(fps) > 20:
            print(f"    ... and {len(fps)-20} more")
    else:
        print(f"  False positives: NONE")

    return results

# Run comparison
print("Loading and comparing all three models...")
prod = analyze_package(MODEL_PATH, "PRODUCTION")
cand = analyze_package(CANDIDATE_PATH, "CURRENT CANDIDATE")
cand_v2 = analyze_package(CANDIDATE_V2_PATH, "CANDIDATE V2")

# Summary comparison
print("\n" + "=" * 60)
print("SUMMARY COMPARISON")
print("=" * 60)
print(f"\n{'Metric':40s} {'Production':>12s} {'Candidate':>12s} {'V2':>12s}")
print(f"{'-'*40} {'-'*12} {'-'*12} {'-'*12}")

t4_p, t4_c, t4_v2 = prod["T4_deep_links"], cand["T4_deep_links"], cand_v2["T4_deep_links"]
print(f"{'T4 FP total (out of 160)':40s} {t4_p['medium']+t4_p['high']:>12d} {t4_c['medium']+t4_c['high']:>12d} {t4_v2['medium']+t4_v2['high']:>12d}")
print(f"{'T4 HIGH (out of 160)':40s} {t4_p['high']:>12d} {t4_c['high']:>12d} {t4_v2['high']:>12d}")
print(f"{'T4 MEDIUM (out of 160)':40s} {t4_p['medium']:>12d} {t4_c['medium']:>12d} {t4_v2['medium']:>12d}")
print(f"{'T3 phish detected (/12)':40s} {prod['T3_synthetic']['caught']:>12d} {cand['T3_synthetic']['caught']:>12d} {cand_v2['T3_synthetic']['caught']:>12d}")
print(f"{'T5 adversarial detected (/8)':40s} {prod['T5_adversarial']['caught']:>12d} {cand['T5_adversarial']['caught']:>12d} {cand_v2['T5_adversarial']['caught']:>12d}")
print(f"{'T2 legit predicted (/42)':40s} {prod['T2_variation']['legit']:>12d} {cand['T2_variation']['legit']:>12d} {cand_v2['T2_variation']['legit']:>12d}")

io_p, io_c, io_v2 = prod["T4_io"], cand["T4_io"], cand_v2["T4_io"]
print(f"{'.io FP (out of 20)':40s} {io_p['med']+io_p['high']:>12d} {io_c['med']+io_c['high']:>12d} {io_v2['med']+io_v2['high']:>12d}")

ms_p, ms_c, ms_v2 = prod["T4_multisegment"], cand["T4_multisegment"], cand_v2["T4_multisegment"]
print(f"{'Multi-seg FP (out of '+str(ms_v2['total'])+')':40s} {ms_p['med']+ms_p['high']:>12d} {ms_c['med']+ms_c['high']:>12d} {ms_v2['med']+ms_v2['high']:>12d}")

print("\n" + "=" * 60)
print("VALIDATION: Candidate V2 improvements")
print("=" * 60)
v2_vs_cand_fp = (t4_c["medium"] + t4_c["high"]) - (t4_v2["medium"] + t4_v2["high"])
print(f"  Legit deep-link FPs: {t4_c['medium']+t4_c['high']} -> {t4_v2['medium']+t4_v2['high']} (reduction: {v2_vs_cand_fp})")
v2_vs_cand_high = t4_c["high"] - t4_v2["high"]
print(f"  Legit deep-link HIGH: {t4_c['high']} -> {t4_v2['high']} (reduction: {v2_vs_cand_high})")
v2_vs_cand_io = (io_c["med"] + io_c["high"]) - (io_v2["med"] + io_v2["high"])
print(f"  .io FPs: {io_c['med']+io_c['high']} -> {io_v2['med']+io_v2['high']} (reduction: {v2_vs_cand_io})")
v2_vs_cand_ms = (ms_c["med"] + ms_c["high"]) - (ms_v2["med"] + ms_v2["high"])
print(f"  Multi-seg FPs: {ms_c['med']+ms_c['high']} -> {ms_v2['med']+ms_v2['high']} (reduction: {v2_vs_cand_ms})")

# Phishing regressions
t3_reg = cand["T3_synthetic"]["caught"] - cand_v2["T3_synthetic"]["caught"]
t5_reg = cand["T5_adversarial"]["caught"] - cand_v2["T5_adversarial"]["caught"]
print(f"\n  Phishing regressions:")
print(f"  T3 synthetic: {cand['T3_synthetic']['caught']}/12 -> {cand_v2['T3_synthetic']['caught']}/12 (delta: {t3_reg:+d})")
print(f"  T5 adversarial: {cand['T5_adversarial']['caught']}/8 -> {cand_v2['T5_adversarial']['caught']}/8 (delta: {t5_reg:+d})")
if t3_reg == 0 and t5_reg == 0:
    print("  -> NO REGRESSIONS in phishing detection")
else:
    print("  -> WARNING: Phishing detection regressed!")


