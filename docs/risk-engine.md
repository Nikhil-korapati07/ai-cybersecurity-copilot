# Deterministic Risk Engine

The unified risk engine is a deterministic heuristic. It is not a calibrated probability of compromise and does not use generative AI, network access, model loading, or current time.

## Inputs

- The local phishing service classification: `LOW`, `MEDIUM`, or `HIGH`.
- Normalized threat-intelligence provider results from Google Safe Browsing and URLhaus.

The behavior anomaly model is not included in URL scoring because it analyzes behavior telemetry rather than URL evidence.

## Contributions

| Evidence | Contribution |
| --- | ---: |
| Local phishing classification `LOW` | 0 |
| Local phishing classification `MEDIUM` | 20 |
| Local phishing classification `HIGH` | 35 |
| Google Safe Browsing successful malicious match | 35 |
| URLhaus successful malicious match | 25 |
| Both configured providers independently report a malicious match | 5 agreement bonus |

The score is clamped to the inclusive range `0..100`. Each provider contributes at most once. Threat types and other fields do not add additional points.

## Thresholds

- `0-30`: `LOW`
- `31-69`: `MEDIUM`
- `70-100`: `HIGH`

## Provider states

Only `success` with an explicit malicious match contributes positive evidence. `not_configured`, `unavailable`, and `error` contribute zero and do not imply that the URL is clean. A successful clean result also contributes zero; it is not a safety guarantee.

## Response

URL analysis retains the local model result under `local_ml` and returns the normalized provider section under `threat_intelligence`. The unified result is returned under `risk`:

```json
{
  "risk": {
    "score": 65,
    "level": "MEDIUM",
    "factors": [],
    "signals": {}
  }
}
```

The top-level `risk_score` and `risk_level` mirror the unified result for compatibility with the existing dashboard contract.

## Limitations

The local model is lexical and its existing output is treated as a classification band, not a calibrated probability. Provider coverage depends on configuration, availability, rate limits, and provider response quality. The engine does not prove that a URL is safe or compromised.