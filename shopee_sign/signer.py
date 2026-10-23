"""ShopeeSigner — pythonic wrapper around the on-device RPC."""
from __future__ import annotations

import base64
import json
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Dict, Mapping, Optional


class SignerError(RuntimeError):
    pass


@dataclass
class SignerStatus:
    ready: bool
    port: int
    raw: Dict


class ShopeeSigner:
    """Call SHPSSDK.requestDefense via the on-device Xposed RPC.

    Setup assumptions
    -----------------
    1. Device has com.shopee.id installed with the LSPosed modules
       `com.simo.ssl.killer` (SSL pin bypass) and `com.rev.shopeesign`
       (RPC injector) scoped to com.shopee.id.
    2. Device is reachable over adb and Shopee process is alive.
    3. `adb forward tcp:28881 tcp:28881` or an equivalent reverse tunnel
       is established (the constructor sets this up for you).

    Usage
    -----
    >>> s = ShopeeSigner(serial="143382554V104575")
    >>> s.wait_ready()
    >>> headers = s.sign("https://mall.shopee.co.id/api/v4/pages/bottom_tab_bar")
    >>> for k, v in headers.items():
    ...     print(k, len(v))
    """

    def __init__(
        self,
        *,
        host: str = "127.0.0.1",
        port: int = 28881,
        serial: Optional[str] = None,
        auto_forward: bool = True,
        shopee_pkg: str = "com.shopee.id",
    ) -> None:
        self.host = host
        self.port = port
        self.serial = serial
        self.shopee_pkg = shopee_pkg
        if auto_forward and serial:
            self._adb_forward()

    # ------------------------------------------------------------------ setup
    def _adb(self, *args: str, capture: bool = True) -> str:
        cmd = ["adb"]
        if self.serial:
            cmd += ["-s", self.serial]
        cmd += list(args)
        proc = subprocess.run(cmd, capture_output=capture, text=True, timeout=20)
        if proc.returncode != 0:
            raise SignerError(f"adb {' '.join(args)} failed: {proc.stderr.strip()}")
        return (proc.stdout or "").strip()

    def _adb_forward(self) -> None:
        self._adb("forward", f"tcp:{self.port}", f"tcp:{self.port}")

    def ensure_shopee_running(self, max_wait: float = 30.0) -> int:
        """Return the Shopee pid, launching the app if necessary."""
        pid = self._pid()
        if pid:
            return pid
        self._adb("shell", "monkey", "-p", self.shopee_pkg,
                  "-c", "android.intent.category.LAUNCHER", "1")
        deadline = time.time() + max_wait
        while time.time() < deadline:
            pid = self._pid()
            if pid:
                return pid
            time.sleep(1.0)
        raise SignerError(f"{self.shopee_pkg} failed to launch")

    def _pid(self) -> int:
        out = self._adb("shell", "pidof", self.shopee_pkg)
        try:
            return int(out.split()[0])
        except (ValueError, IndexError):
            return 0

    # ------------------------------------------------------------------ RPC
    def _get(self, path: str) -> Dict:
        return self._request("GET", path, None)

    def _post(self, path: str, body: Mapping) -> Dict:
        return self._request("POST", path, body)

    def _request(self, method: str, path: str, body: Optional[Mapping]) -> Dict:
        url = f"http://{self.host}:{self.port}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method,
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=15) as rsp:
                return json.loads(rsp.read().decode())
        except urllib.error.URLError as e:
            raise SignerError(f"RPC {method} {path} failed: {e}") from None

    def status(self) -> SignerStatus:
        raw = self._get("/status")
        return SignerStatus(ready=bool(raw.get("ready")),
                            port=int(raw.get("port", self.port)), raw=raw)

    def wait_ready(self, timeout: float = 30.0) -> None:
        self.ensure_shopee_running()
        deadline = time.time() + timeout
        last_err: Optional[Exception] = None
        while time.time() < deadline:
            try:
                if self.status().ready:
                    return
            except SignerError as e:
                last_err = e
            time.sleep(1.0)
        raise SignerError(f"RPC did not become ready in {timeout:.0f}s: {last_err}")

    def sign(self, url: str, body: bytes = b"") -> Dict[str, str]:
        """Return the complete signed header map for a Shopee API call.

        The returned header NAMES include at least ``x-sap-ri`` plus 1 stable
        per-URL token and 2-3 call-random tokens (empirical corpus
        characterisation). Values are 20-byte SHA-1 digests (base64, 28 chars)
        or ~1356-byte hybrid-encrypted blobs (base64, ~1808 chars). Header set
        differs for the ``x-sap-a`` scheme used by shpsec endpoints.
        """
        body_b64 = base64.b64encode(body or b"").decode()
        rsp = self._post("/sign", {"url": url, "body_b64": body_b64})
        if not rsp.get("ok"):
            raise SignerError(f"sign failed: {rsp.get('error')}")
        return dict(rsp["headers"])
