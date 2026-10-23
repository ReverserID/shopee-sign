# Shopee ID request-sign — reversed generation recipe

Target: `com.shopee.id` 3.83.36, `SHPSSDK.requestDefense(String url, byte[] body) -> Map<String,String>`
Native: `com.shopee.shpssdk.wvvvuwwu.vuwuuwvw(byte[],byte[]) -> String` (libshpssdk.so, VM dispatcher `FUN_00411f08`)

## Hook evidence (LSPosed, live app)
- `HINT wvvvuwwu.*` — every native wrapper entry/exit with arg preview + result preview
- `NATIVE_IN url_len / body_len + hex(url[0:120])` → `NATIVE_OUT len + head/tail JSON`
- `SDK.getShortToken` — constant per boot:
  `CJESVn1OnxiYGl6avKjOzQ==|2LLXS7vx54smviG5DrIr72lolty8Dt/Ow7M2DxVnL12bwXdWCeByIX2DOrZR5BV4wZ+yyBww1F9U+gsZTTSZIkvVWnIKm6DdUHQbZpDfiKCOHV8=|kTBm7BsS3yWq7Vhl|08|1`
  (also observed as `fWODyJOTLQ+UEpl0...` after session refresh — session-scoped, not per-request)
- `PREF getString` — `SPHelper_sp_main` + whitelist keys:
  `sp_key_java_sample_white_list`, `sp_key_native_sample_white_list`,
  `sp_key_anr_sample_white_list`, `sp_key_user_id=1177416568`, `app_version=3.83.36`, …
- `HINT UUID` — `UUID.randomUUID()` per call (nonce ingredient)
- `HINT elapsedRealtime` — `SystemClock.elapsedRealtime()` per call (timestamp ingredient)
- `CRYPTO` — Java layer only: `MessageDigest.digest` MD5(16B)/SHA1(20B)/SHA256(32B),
  `Base64.encode in_len=*`, `Cipher.doFinal in_len=128` (RSA block), `SecretKeySpec.getEncoded`.
  Zero Java `Mac.doFinal` → HMAC/AES-GCM lives inside native VM.

## Header taxonomy (150-call corpus + live hooks)
- `x-sap-ri` — 52 hex chars = 26-byte nonce, fresh every call. Binds request to nonce+time.
- 1 stable 8-hex header per URL (e.g. `1a9ec9b9` for `bottom_tab_bar`) — 28-char b64 = 20-byte SHA-1 digest. URL-bound.
- 2–3 random 8-hex headers per call — 28-char b64 (20B hash) for metadata, ~1356–1900-char b64 blob = RSA+AES hybrid payload (session key + device/bundle fingerprint).
- `x-sap-a` scheme (shpsec/report endpoints) — single 2.7KB blob, different construction.

## Generation flow (recreated)
1. Java collects `(url.getBytes(), body bytes)` in `antifraud.b/d.intercept` (OkHttp) — Cronet path delegates to same interceptor.
2. Calls native `vuwuuwvw(url, body)`.
3. Native reads: SharedPreferences (`SPHelper_sp_main` session/device keys), `getShortToken`, `PackageInfo` (pkg, versionCode 38336, versionName, signatures, `sourceDir`), `ANDROID_ID`, `Settings`, UUID nonce, elapsedRealtime, Build fields.
4. Native VM computes: nonce → `x-sap-ri`; URL hash → stable header; metadata hashes + RSA+AES envelope → random headers.
5. Java `vwuvvvwvw(json)` parses native JSON string into header map; `updateRequestCfg(X-Sp-A)` feeds server response back into next-call state.

## What is reimplemented in `shopee_sign/offline.py`
- Exact header-set SHAPE: `x-sap-ri` format, stable-per-URL header selection, random 8-hex names, 28-char SHA-1 b64 values, ~1808-char blob placeholder shape.
- Session constants (`SESSION_TOKEN`, stable-header table) extracted from live hooks.

## What still requires the native VM (not yet ported)
- Random 8-hex header NAMES per call (server-mapped token IDs).
- ~1356B RSA+AES blob contents (session key + device fingerprint, encrypted).
- `x-sap-ri` nonce derivation (UUID + elapsedRealtime + native mixing — exact mixing unknown).
- Until the VM opcode table in `FUN_00411f08` is emulated, valid signatures come from the live native via `ShopeeSigner` RPC. `offline.py` reproduces structure for plumbing tests, not server-accepted signatures.
