"""
D3 - Brand-impersonation & punycode-homograph heuristics (LOCAL only).

Zero network access. Pure string analysis of the hostname:

  * registrable-domain extraction (reuses the Phase-1 helper logic,
    duplicated here line-for-line to keep this package standalone;
    parity is covered by tests)
  * lowercase + leetspeak normalization (1->l, 0->o, 3->e, 5->s,
    7->t, $->s, @->a)
  * containment detection (normalized brand inside normalized label)
  * similarity detection (SequenceMatcher ratio >= 0.92)
  * exact/suffix allowlisting so legitimate brand domains never
    self-trigger
  * punycode handling: presence is reported separately from
    brand-targeting; ONLY a decoded homograph that matches a
    protected brand produces the stronger signal.

Evidence shape:
    {
        "impersonates": "<brand>" | None,
        "similarity": float | None,
        "method": "containment"|"similarity"|"normalized_exact"
                  |"punycode_homograph" | None,
        "punycode_present": bool,
        "punycode_brand_impersonation": bool,
        "status": "success",
        "source": "LOCAL_HEURISTIC",
    }
"""

import json
import os
import re
import unicodedata
from difflib import SequenceMatcher
from urllib.parse import urlparse

# Common visually-confusable codepoints projected onto their ASCII
# equivalents so IDN-decoded homographs can be matched against brands.
_HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0443": "y", "\u0445": "x", "\u0456": "i",
    "\u0455": "s", "\u04cf": "l", "\u0501": "d", "\u0261": "g",
    "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03b9": "i",
    "\u03bd": "v", "\u03c1": "p", "\u03ba": "k", "\u2126": "ohm",
}


def _homoglyph_to_ascii(text: str) -> str:
    """NFKC-normalize then project known homoglyphs onto ASCII."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(_HOMOGLYPHS.get(ch, ch) for ch in text)

SIMILARITY_THRESHOLD = 0.92

# Two-part public suffixes for registrable-domain approximation.
SECOND_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.jp", "ne.jp", "or.jp",
    "com.au", "net.au", "org.au", "com.br", "com.cn", "com.mx", "co.in",
    "co.nz", "com.sg", "com.tr", "co.kr", "com.tw", "com.hk", "co.za",
    "com.ar", "com.pk", "com.ph", "com.my", "com.vn", "co.il", "com.sa",
    "com.eg", "com.ng", "com.gh", "co.ke",
}

_LEET = str.maketrans({
    "1": "l", "0": "o", "3": "e", "5": "s", "7": "t", "$": "s", "@": "a",
})

_BRANDS = None       # lazy-loaded from brand_list.json
_ALLOWLIST = None


def strip_www(hostname: str) -> str:
    h = (hostname or "").lower()
    if h.startswith("www."):
        h = h[4:]
    return h


def registrable_domain(hostname: str) -> str:
    """Approximate eTLD+1 (same logic as ml/features_v2.py)."""
    h = strip_www(hostname)
    parts = [p for p in h.split(".") if p]
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL_TLDS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


def domain_label(registrable: str) -> str:
    """The brand-carrying part of a registrable domain.

    google.com -> 'google' · paypa1-secure.com -> 'paypa1-secure'
    google.co.uk -> 'google' (second-level suffix removed)
    """
    parts = [p for p in registrable.split(".") if p]
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL_TLDS:
        return parts[-3]
    if len(parts) >= 2:
        return parts[-2]
    return parts[0] if parts else ""


def normalize_label(label: str) -> str:
    """Lowercase + leetspeak normalization + hyphen/space collapse."""
    normalized = (label or "").lower().translate(_LEET)
    normalized = re.sub(r"[^a-z0-9]+", "", normalized)
    return normalized


def _load_brand_data():
    global _BRANDS, _ALLOWLIST
    if _BRANDS is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "brand_list.json")
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        _BRANDS = [b.lower() for b in data.get("brands", [])]
        _ALLOWLIST = list(data.get("allowlist", []))
    return _BRANDS, _ALLOWLIST


def _is_allowlisted(hostname: str, registrable: str, allowlist) -> bool:
    host = strip_www(hostname)
    for entry in allowlist:
        entry = entry.lower()
        if entry.startswith("*."):
            suffix = entry[2:]
            if host == suffix or host.endswith("." + suffix):
                return True
        elif registrable == entry or host == entry:
            return True
    return False


def _match_against_brands(candidate_labels, brands):
    """Return (brand, score, method) for the strongest match or None."""
    best = None
    for raw_label in candidate_labels:
        norm_label = normalize_label(raw_label)
        if not norm_label:
            continue
        for brand in brands:
            norm_brand = normalize_label(brand)
            if not norm_brand:
                continue
            if norm_label == norm_brand:
                candidate = (brand, 1.0, "normalized_exact")
            elif norm_brand in norm_label:
                ratio = SequenceMatcher(None, norm_label, norm_brand).ratio()
                candidate = (brand, max(ratio, 0.93), "containment")
            else:
                ratio = SequenceMatcher(None, norm_label, norm_brand).ratio()
                candidate = (
                    brand, ratio, "similarity"
                ) if ratio >= SIMILARITY_THRESHOLD else None
            if candidate and (best is None or candidate[1] > best[1]):
                best = candidate
    return best


def check_brand_impersonation(url_or_hostname: str) -> dict:
    """Analyze a URL/hostname for protected-brand impersonation.

    Never performs network I/O. Safe for any input string.
    """
    brands, allowlist = _load_brand_data()

    raw = (url_or_hostname or "").strip()
    hostname = urlparse(raw).hostname if "://" in raw else raw
    hostname = (hostname or "").lower()
    registrable = registrable_domain(hostname)

    evidence = {
        "impersonates": None,
        "similarity": None,
        "method": None,
        "punycode_present": "xn--" in hostname,
        "punycode_brand_impersonation": False,
        "status": "success",
        "source": "LOCAL_HEURISTIC",
    }

    allowlisted = _is_allowlisted(hostname, registrable, allowlist)

    # --- direct ASCII analysis on the registrable label ---
    if not allowlisted:
        candidates = [domain_label(registrable)]
        # subdomain-carried brands: e.g. paypal-login.example.com
        stripped = strip_www(hostname)
        rd_prefix = stripped[: len(stripped) - len(registrable)] if \
            stripped.endswith(registrable) else ""
        if rd_prefix:
            candidates.append(rd_prefix.rstrip("."))
        match = _match_against_brands(candidates, brands)
        if match:
            brand, score, method = match
            evidence.update(
                impersonates=brand, similarity=round(score, 4), method=method
            )

    # --- punycode / homograph analysis ---
    if evidence["punycode_present"]:
        decoded_labels = []
        for label in hostname.split("."):
            if label.startswith("xn--"):
                try:
                    decoded = label.encode("ascii").decode("idna")
                    decoded_labels.append(decoded)
                except Exception:
                    continue
        evidence["decoded_labels"] = decoded_labels
        if decoded_labels and not allowlisted:
            # Project homoglyphs onto ASCII so e.g. Cyrillic
            # 'аррӏе' becomes comparable with the brand 'apple'.
            ascii_labels = [_homoglyph_to_ascii(d) for d in decoded_labels]
            match = _match_against_brands(ascii_labels, brands)
            if match:
                brand, score, method = match
                # A punycode homograph targeting a brand outranks any
                # plain-ASCII finding for explainability.
                evidence.update(
                    impersonates=brand,
                    similarity=round(score, 4),
                    method="punycode_homograph",
                    punycode_brand_impersonation=True,
                )

    return evidence