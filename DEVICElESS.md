# Deviceless Shopee Sign Generator (Unidbg, no phone)

## Run
```
cd unidbg-sign
java -Xmx1g -jar target/shopeesign-1.0.jar 28953 /path/to/base.apk
```
Arsip APK: `com.shopee.id/base.apk` (72MB, 16 dex). Argumen ke-2 = path APK agar
method Java `wvvvuwwu.vuwuuuvv` dieksekusi dari dex asli.

## Sign
```
POST http://127.0.0.1:28953/sign  {"url":"<full url>","body_b64":"<base64 body>"}
-> {"ok":true,"raw":"{\"1a9ec9b9\": ..., \"x-sap-ri\": ...}"}
```
Parse `raw` JSON -> header map, kirim sebagai HTTP header via HTTP Toolkit proxy.

## Verified
- `search_hint?keyword=sepatu` -> HTTP 200, real suggestions (deviceless).
- `pages/bottom_tab_bar` -> HTTP 200 (deviceless sign + replay).

## How it works
- Unidbg loads libshpssdk.so + libc++_shared.so, JNI_OnLoad registers 6 natives.
- Patched anti-emu at file offset 0xd7184 (mov x0,#0; ret).
- ShopeeJni mocks: ActivityThread, Context, PackageManager/PackageInfo
  (versionCode 38336, versionName 3.83.36, installer com.android.vending,
  signatures, sourceDir, flags), SharedPreferences backed by
  106 real pref files (293 entries, SPHelper_sp_main etc.),
  JCE MessageDigest/Cipher/Mac delegated to host JCA, UUID/Looper stubs.
- Java helpers in dex (vuwuuuvv dispatcher) execute for real.
