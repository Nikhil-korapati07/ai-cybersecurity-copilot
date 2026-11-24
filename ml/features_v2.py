"""
Phase 1 - Representation-invariant phishing URL features (v2).

Single source of truth for:
  * the 24-feature schema (domain-family features are computed on the
    REGISTRABLE DOMAIN with a leading "www." stripped, so that
    google.com and www.google.com produce IDENTICAL domain features),
  * the suspicious-TLD / second-level-TLD reference lists,
  * the PhiUSIIL dataset loader (ucimlrepo primary, direct UCI zip fallback).

The FastAPI service (backend/services/phishing_service.py) carries a
line-locked copy of extract_features_v2(); parity is enforced by
backend/tests/test_phishing_service_v2.py.
"""

import io
import re
import zipfile
import tempfile
import os

import numpy as np
import pandas as pd
from urllib.parse import urlparse

# ---------------------------------------------------------------
# Feature schema (ORDER IS CONTRACT - do not reorder)
# ---------------------------------------------------------------

FEATURE_NAMES_V2 = [
    # --- domain-family (representation-invariant: computed on the
    #     host with a leading "www." stripped) ---
    "domain_length",          # length of stripped host
    "rd_length",              # length of registrable domain (eTLD+1)
    "domain_dot_count",       # dots in stripped host
    "domain_hyphen_count",    # hyphens in stripped host
    "domain_digit_count",     # digits in stripped host
    "is_ip_address",          # host is an IP literal
    "subdomain_depth",        # host labels minus registrable-domain labels
    "tld_length",             # length of the TLD
    "tld_is_suspicious",      # TLD on the abuse-prone list
    "domain_has_punycode",    # any "xn--" label (IDN homograph indicator)
    # --- URL-family (path / query / scheme) ---
    "url_length",             # full normalized URL length
    "path_length",
    "query_length",
    "url_hyphen_count",       # hyphens anywhere in the URL
    "url_digit_count",        # digits anywhere in the URL
    "slash_count",
    "question_count",
    "equal_count",
    "ampersand_count",
    "percent_count",          # percent-encoding present
    "at_count",               # '@' userinfo trick
    "is_https",
    "suspicious_keyword_count",
    "has_double_dot",
]

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "verification", "secure", "account", "update",
    "password", "bank", "signin", "confirm", "wallet", "payment",
    "crypto", "billing", "authorize",
]

# Abuse-prone TLDs (published abuse-prone TLD research; moderate list).
SUSPICIOUS_TLDS = {
    "tk", "xyz", "top", "gq", "cf", "ml", "ga", "buzz", "click", "work",
    "link", "info", "live", "rest", "country", "kim", "stream", "gdn",
    "mom", "party", "science", "men", "date", "faith", "zip", "review",
    "loan", "download", "racing", "win", "bid", "cam", "quest", "cfd",
    "sbs", "icu", "monster", "lol", "pw",
}

# Two-part public suffixes used to approximate the registrable domain
# without bundling the full Public Suffix List.
SECOND_LEVEL_TLDS = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "co.jp", "ne.jp", "or.jp",
    "com.au", "net.au", "org.au", "com.br", "com.cn", "com.mx", "co.in",
    "co.nz", "com.sg", "com.tr", "co.kr", "com.tw", "com.hk", "co.za",
    "com.ar", "com.pk", "com.ph", "com.my", "com.vn", "co.il", "com.sa",
    "com.eg", "com.ng", "com.gh", "co.ke",
}

LEGITIMATE_DEEP_LINK_PATHS = (
    "/login",
    "/signin",
    "/auth/login",
    "/auth/signin",
    "/account",
    "/account/settings",
    "/dashboard",
    "/profile",
    "/settings",
    "/preferences",
    "/help",
    "/support",
    "/docs",
    "/products",
    "/products/item",
    "/cart",
    "/checkout",
    "/search?q=test",
    "/docs/getting-started",
    "/support/contact",
)


def strip_www(hostname: str) -> str:
    """Remove a single leading 'www.' label (representation invariance)."""
    h = (hostname or "").lower()
    if h.startswith("www."):
        h = h[4:]
    return h


def registrable_domain(hostname: str) -> str:
    """Approximate eTLD+1 using a small second-level-TLD list."""
    h = strip_www(hostname)
    parts = h.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in SECOND_LEVEL_TLDS:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


def is_ip_address(hostname: str) -> int:
    if not hostname:
        return 0
    parts = hostname.split(".")
    return int(len(parts) == 4 and all(part.isdigit() for part in parts))


def extract_features_v2(url: str) -> list:
    """Extract the 24 representation-invariant features from a URL.

    The URL is expected to be already normalized (scheme present),
    matching PhishingService.normalize_url() output.
    """
    url = str(url).strip()
    parsed = urlparse(url)
    raw_host = parsed.hostname or ""
    host = strip_www(raw_host)
    path = parsed.path or ""
    query = parsed.query or ""
    url_lower = url.lower()

    rd = registrable_domain(raw_host)
    tld = rd.rsplit(".", 1)[-1] if "." in rd else rd

    domain_digits = sum(c.isdigit() for c in host)
    url_digits = sum(c.isdigit() for c in url)
    keyword_count = sum(k in url_lower for k in SUSPICIOUS_KEYWORDS)

    return [
        # domain-family (invariant under www / path / query changes)
        len(host),
        len(rd),
        host.count("."),
        host.count("-"),
        domain_digits,
        is_ip_address(raw_host),
        max(0, len(host.split(".")) - len(rd.split("."))),
        len(tld),
        int(tld in SUSPICIOUS_TLDS),
        int("xn--" in host),
        # URL-family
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


# ---------------------------------------------------------------
# Dataset loading (ucimlrepo primary, direct UCI zip fallback)
# ---------------------------------------------------------------

UCI_ZIP_URL = (
    "https://archive.ics.uci.edu/static/public/967/"
    "phiusiil+phishing+url+dataset.zip"
)


def load_phiusiil():
    """Return a DataFrame with columns ['URL', 'label'] (int label)."""
    try:
        from ucimlrepo import fetch_ucirepo

        dataset = fetch_ucirepo(id=967)
        df = pd.DataFrame({
            "URL": dataset.data.features["URL"].astype(str),
            "label": dataset.data.targets["label"].astype(int),
        })
    except Exception:
        import urllib.request

        tmp = tempfile.mkdtemp(prefix="phiusiil_")
        try:
            zip_path = os.path.join(tmp, "ds.zip")
            urllib.request.urlretrieve(UCI_ZIP_URL, zip_path)
            with zipfile.ZipFile(zip_path) as zf:
                csv_name = [
                    n for n in zf.namelist() if n.lower().endswith(".csv")
                ][0]
                df = pd.read_csv(
                    io.BytesIO(zf.read(csv_name)), usecols=["URL", "label"]
                )
        finally:
            import shutil

            shutil.rmtree(tmp, ignore_errors=True)

    df.columns = [str(c).strip().lstrip("﻿") for c in df.columns]
    df = df.dropna()
    df["URL"] = df["URL"].astype(str)
    df["label"] = df["label"].astype(int)
    df = df.drop_duplicates(subset=["URL"]).reset_index(drop=True)
    return df


def _host_and_scheme(url: str):
    parsed = urlparse(str(url).strip())
    host = parsed.hostname or ""
    scheme = parsed.scheme.lower() or "https"
    return scheme, strip_www(host)


def apex_root_variant(url: str):
    """Neutral structural variant: scheme://stripped-host/

    Applied to BOTH classes during augmentation so that a root path
    alone is evidence-neutral; classification must come from domain
    quality (TLD, hyphens, IP, keywords...), not path presence.
    """
    scheme, host = _host_and_scheme(url)
    if not host:
        return []
    variant = f"{scheme}://{host}/"
    return [variant] if variant != str(url).strip() else []


def benign_deep_link_variants(url: str):
    """Return ordinary deep-link shapes for a legitimate training URL.

    The upstream legitimate class contains root URLs but no non-root
    paths. Generate common application and content paths for each
    legitimate training hostname; this does not whitelist domains or
    change the feature representation. Called on the training split
    only.
    """
    scheme, host = _host_and_scheme(url)
    if not host:
        return []
    return [f"{scheme}://{host}{path}" for path in LEGITIMATE_DEEP_LINK_PATHS]


def variation_augment(url: str):
    """Yield representation variants of a URL (www-flip, slash-flip).

    Deliberately does NOT flip the scheme: https/http is a genuine
    predictive signal and must not be diluted.
    """
    variants = []
    u = str(url).strip()
    parsed = urlparse(u)
    host = parsed.hostname or ""

    # www-flip
    if host.startswith("www."):
        flipped = u.replace("://www.", "://", 1)
    elif host:
        flipped = u.replace("://", "://www.", 1)
    else:
        flipped = u
    if flipped != u:
        variants.append(flipped)

    # trailing-slash flip
    if parsed.path == "":
        variants.append(u.rstrip("/") + "/")
    elif parsed.path.endswith("/") and len(parsed.path) > 1:
        variants.append(u[:-1].rstrip("/"))

    # de-duplicate and drop the original
    seen, out = set(u), []
    for v in variants:
        if v not in seen:
            seen.add(v)
            out.append(v)
    return out