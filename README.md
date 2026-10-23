# shopee-sign

Deviceless Shopee request-signature REST API. Emulates `libshpssdk.so` on PC via Unidbg — no phone needed.

## Run (Dokploy or local Docker)

```bash
docker compose up -d --build
curl http://127.0.0.1:28953/status
```

## API

`POST /sign` with JSON `{"url": "<full url>", "body_b64": "<base64 body>"}` returns `{"ok":true,"raw":"<signed header JSON>"}`. Parse `raw` and attach as request headers.

Example: `python search_deviceless.py sepatu` (needs HTTP Toolkit proxy for replay).
