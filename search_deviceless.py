#!/usr/bin/env python3
"""Deviceless Shopee search: sign with local Unidbg, replay via HTTP Toolkit."""
import gzip
import json
import ssl
import sys
import urllib.request

UNIDBG = "http://127.0.0.1:28953/sign"
PROXY = "http://127.0.0.1:8000"
CAFILE = "C:/Users/Administrator/AppData/Local/httptoolkit/Config/ca.pem"

COOKIES = (
    "SPC_CLIENTID=BDPR7FKUorIHGgugjnytmzdbubkbpnro; "
    "shopee_app_version=29361; shopee_rn_bundle_version=5060051; "
    "SPC_U=-; SPC_EC=-; language=id; SPC_RNBV=5060051; "
    "SPC_DID=BDPR7FKUorIHGguggWWjhxkRbXs+8eWFeMv+5xlhqaA8=; "
    "SPC_F=c283f5467121a446_unknown; "
    "REC_T_ID=ae7a611f-c071-11f1-8314-36feb5d32e21; "
    "csrftoken=KkEr2hxUDZkNEGVKdhOi5v9vZNz9iWT; shopee_token=null; username=null"
)


def sign(url: str, body: bytes = b"") -> dict:
    import base64
    payload = json.dumps({"url": url, "body_b64": base64.b64encode(body).decode()}).encode()
    req = urllib.request.Request(UNIDBG, data=payload, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as rsp:
        j = json.loads(rsp.read())
    assert j.get("ok"), j
    return json.loads(j["raw"])


def main() -> int:
    keyword = sys.argv[1] if len(sys.argv) > 1 else "sepatu"
    url = (f"https://mall.shopee.co.id/api/v4/search/search_hint?keyword={urllib.parse.quote(keyword)}")
    print(f"[SIGN] {url}")
    headers = sign(url)
    print(f"[SIGNED] {len(headers)} headers: {sorted(headers)[:6]}")

    proxy = urllib.request.ProxyHandler({"https": PROXY, "http": PROXY})
    ctx = ssl.create_default_context(cafile=CAFILE)
    opener = urllib.request.build_opener(proxy, urllib.request.HTTPSHandler(context=ctx))
    req = urllib.request.Request(url, headers={
        "User-Agent": "com.shopee.id/38336 (Linux; U; Android 15; en_US; Infinix X6873; Build/AP3A.240905.015.A2; Cronet/102.0.5005.61)",
        "Accept-Encoding": "gzip", "Cookie": COOKIES, "shopee_http_dns_mode": "1", **headers,
    }, method="GET")
    try:
        with opener.open(req, timeout=30) as rsp:
            body = rsp.read()
            if rsp.headers.get("Content-Encoding") == "gzip":
                try: body = gzip.decompress(body)
                except Exception: pass
            print(f"[HTTP {rsp.status}] {len(body)} bytes")
            print(body[:600].decode("utf-8", "replace"))
    except urllib.error.HTTPError as e:
        eb = e.read()
        print(f"[HTTP ERROR] {e.code}: {eb[:300]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
