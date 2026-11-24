# FINAL MODEL TRAINING REPORT

## Summary

**ONE adjustment made:** Restored `SAMPLE_PER_CLASS` from `10,000` to `90,000` (production level), restored `MAX_AUGMENT_PER_CLASS` from `5,000` to `30,000`, and restored `N_ESTIMATORS` from `100` to `200`, while preserving ALL V2 legitimate-domain/path augmentation (supplementary .io/.dev/.app/.co domains + 20 deep-link paths per host).

**Result:** T1 gates NOT met. T3-T5 preserved but T4 regressed. **STOP — Do NOT promote to production.**

---

## 1. Root Cause Confirmation

| Parameter | V2 Value | Production Value | Final Value |
|-----------|----------|-----------------|-------------|
| `SAMPLE_PER_CLASS` | 10,000 | 90,000 | 90,000 (restored) |
| `MAX_AUGMENT_PER_CLASS` | 5,000 | 30,000 | 30,000 (restored) |
| `N_ESTIMATORS` | 100 | 200 | 200 (restored) |
| `MAX_DEPTH` | 18 | 18 | 18 (unchanged) |
| Supplementary domains | 69 domains | 0 | 69 domains (preserved) |
| Deep-link augmentation | Yes (Phase 1+2) | Phase 1 only | Phase 1+2 (preserved) |

The 9x reduction in training data (90K to 10K) was the primary cause of T1 degradation. Restoring it improved T1 from 98.05%/4.17% to 98.41%/3.09%, but the V2 supplementary augmentation adds enough signal dilution to push it just past the gate threshold.

---

## 2. Training Metadata

| Metric | Value |
|--------|-------|
| Dataset | UCI PhiUSIIL id=967 |
| Rows after dedup | 235,370 |
| Total pool | 180,000 (90K per class) |
| Unique domains in pool | 124,278 |
| Domain-level split | train=146,074 / test=33,926 |
| Train matrix | 146,074 x 24 features |
| Test matrix | 33,926 x 24 features |
| Phase 1 augmentation | 60,002 variants (30,001 phish + 30,001 legit) |
| Phase 2 supplementary | 1,380 variants (69 domains x 20 deep-link paths) |
| TLD breakdown | .io=23, .dev=15, .app=15, .co=16 |
| Total training rows | 207,456 |
| Final class distribution | phish=104,254, legit=103,202 |
| Trees | 200 |
| Max depth | 18 |
| Calibration | sigmoid, cv=3 |
| Model file size | 67.5 MB (70,759,492 bytes) |

---

## 3. T1-T5 Validation Results (Final Candidate)

| Test | Result | Details |
|------|--------|---------|
| T1 accuracy >= 98.5% | FAIL | 98.41% (need 98.5%) |
| T1 FPR <= 3% | FAIL | 3.09% (need <= 3%) |
| T2 legit >= 40/42 | PASS | 42/42 |
| T3 phish >= 11/12 | PASS | 12/12 |
| T4 = 0 false positives | REGRESSION | 20 MEDIUM FPs (V2 had 0) |
| T5 adversarial >= 6/8 | PASS | 8/8 |
| Calibration | PASS | 0/42 saturated (>0.995) |

T1 confusion matrix: TP=18,128, TN=15,260, FP=487, FN=51

---

## 4. Four-Way Comparison

| Model | Train Rows | T1 Acc | T1 FPR | T1 FP/FN | T2 (42) | T3 (12) | T4 FPs (160) | T5 (8) | Size |
|-------|-----------|--------|--------|----------|---------|---------|---------------|--------|------|
| Production | 206,075 | 98.61% | 2.74% | 431/41 | 42/42 | 12/12 | 152 FP (HIGH) | -- | 55.9 MB |
| V1 Candidate | 206,076 | 98.52% | 2.86% | 450/53 | 42/42 | 12/12 | 48 FP | 8/8 | 67.9 MB |
| V2 Candidate | 27,940 | 98.05% | 4.17% | 58/9 | 42/42 | 12/12 | 0 FP | 8/8 | 12.4 MB |
| Final Candidate | 207,456 | 98.41% | 3.09% | 487/51 | 42/42 | 12/12 | 20 FP (MEDIUM) | 8/8 | 67.5 MB |

---

## 5. Test Suite Results

25 tests passed in 212.32s (0:03:32)

All 21 existing tests + 4 new FinalCandidateTests passed:
- test_final_candidate_preserves_synthetic_phishing_detection PASS
- test_final_candidate_preserves_adversarial_detection PASS
- test_final_candidate_deep_link_fps PASS (20/160 < 40 threshold)
- test_final_candidate_suspicious_domains_deep_paths_still_high PASS

---

## 6. Decision: STOP

The final candidate does NOT meet T1 gates (98.41% < 98.5%, 3.09% > 3%) and does NOT preserve V2's T4=0 result (20 medium deep-link FPs vs V2's 0). Per task instructions: "If the final candidate does NOT meet the T1 gates while preserving T3-T5, STOP."

Sample-size restoration improved T1 significantly (from 98.05%/4.17% to 98.41%/3.09%) but was insufficient to clear the gates when combined with the V2 supplementary-domain augmentation. The 1,380 supplementary legitimate deep-link examples dilute model precision just enough to tip both accuracy and FPR past the threshold.

**Files produced:**
- ml/train_model_final.py -- training script
- ml/phishing_model_candidate_final.joblib -- trained model (67.5 MB)
- ml/test_domains_final.json -- saved train domain set
- backend/tests/test_phishing_service_v2.py -- added CANDIDATE_FINAL_MODEL_PATH + FinalCandidateTests

**Files NOT modified:**
- ml/phishing_model.joblib (production)
- ml/phishing_model_candidate.joblib (V1)
- ml/phishing_model_candidate_v2.joblib (V2)
- ml/train_model.py, ml/train_model_v2.py, ml/features_v2.py
- Frontend, Chrome extension, API, risk engine
