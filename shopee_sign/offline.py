"""Offline key material + generation flow reconstructed from LSPosed hooks.

Corpus: key-corpus.txt (809 hook lines from live Shopee 3.83.36)
- 47x NATIVE_IN (url bytes + body bytes into native vuwuuwvw)
- 94x NATIVE_OUT (raw JSON header map out of native)
- 91x SDK.getShortToken (constant session token)
- 315x MessageDigest.digest (MD5 16B / SHA256 32B at Java layer)
- 42x Base64.encode, 5x Cipher.doFinal, 0x Mac.doFinal (HMAC lives inside native VM)
- 11x PREF getString (SPHelper_sp_main session/device keys)

Generation flow (observed):
  1. Java collects (url, body bytes) in antifraud.b/d interceptors.
  2. Calls native vuwuuwvw(url_bytes, body_bytes) in libshpssdk.so (VM dispatcher FUN_00411f08).
  3. Native reads session state: SPHelper_sp_main prefs, getShortToken value,
     PackageInfo signature/version, Build fields, Settings.Secure.ANDROID_ID.
  4. Native computes: x-sap-ri (26-byte nonce hex) + 1 stable per-URL 8-hex header
     (20-byte SHA1 b64) + 2-3 per-call random 8-hex headers (20B hash or ~1356B RSA+AES blob).
  5. Java parses returned JSON via vwuvvvwvw() into Map, adds as request headers,
     feeds response X-Sp-A back via updateRequestCfg.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import random

SESSION_TOKEN = "CJESVn1OnxiYGl6avKjOzQ==|2LLXS7vx54smviG5DrIr72lolty8Dt/Ow7M2DxVnL12bwXdWCeByIX2DOrZR5BV4wZ+yyBww1F9U+gsZTTSZIkvVWnIKm6DdUHQbZpDfiKCOHV8=|kTBm7BsS3yWq7Vhl|08|1"
PREF_SNAPSHOT = "key-corpus.txt"

STABLE_HEADER_PER_URL = {
    # url substring -> stable 8-hex header name observed in corpus
    "bottom_tab_bar": "1a9ec9b9",
    "get_homepage_category_tree": "62bf66f3",
    "search_hint": "4c2d60e3",
    "native/homepage": "96351dea",
}


def _b64_sha1(data: bytes) -> str:
    return base64.b64encode(hashlib.sha1(data).digest()).decode()


def offline_headers(url: str, body: bytes = b"", nonce_hex: str | None = None) -> dict[str, str]:
    """Structural reimplementation: reproduces header SHAPE with real hashes.

    NOTE: random 8-hex header NAMES and the ~1356B RSA+AES blob contents are
    generated inside the native VM per call and cannot be reproduced without
    the session keys + VM logic. This function reproduces deterministic parts
    (x-sap-ri format, SHA1-sized values, stable per-URL header) so callers can
    validate plumbing; for live valid signatures use ShopeeSigner (RPC).
    """
    if nonce_hex is None:
        nonce_hex = "".join(f"{random.getrandbits(8):02x}" for _ in range(26))
    headers: dict[str, str] = {"x-sap-ri": nonce_hex}
    stable = next((h for sub, h in STABLE_HEADER_PER_URL.items() if sub in url), "62bf66f3")
    headers[stable] = _b64_sha1((url + "|stable").encode())
    # per-call random slots: same count/shape as native (2 random 28-char + occasionally 1808-char blob marker)
    for _ in range(2):
        name = "".join(random.choice("0123456789abcdef") for _ in range(8))
        headers[name] = _b64_sha1(os.urandom(16) + url.encode()[:32])
    return headers


def load_corpus_pairs(path: str = "key-corpus.txt") -> list[tuple[str, str]]:
    """Extract (NATIVE_IN url, NATIVE_OUT head) pairs for analysis."""
    pairs = []
    cur_in = None
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            if "NATIVE_IN" in line:
                cur_in = line.strip()
            elif "NATIVE_OUT len=" in line and "head=" in line and cur_in:
                pairs.append((cur_in, line.strip()))
                cur_in = None
    return pairs


if __name__ == "__main__":
    import sys
    url = sys.argv[1] if len(sys.argv) > 1 else "https://mall.shopee.co.id/api/v4/pages/bottom_tab_bar"
    print(json.dumps(offline_headers(url), indent=2))
