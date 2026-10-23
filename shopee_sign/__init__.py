"""Shopee ID request-signer client.

Signing is performed inside com.shopee.id by the native JNI function
    com.shopee.shpssdk.wvvvuwwu.vuwuuwvw(byte[] url, byte[] body) -> String (JSON)
which is implemented in libshpssdk.so behind a VM-protected dispatcher
(JNI_OnLoad @0x0041412c -> FUN_00411f08 70 KB switch table).

A pure-Python port requires emulating that VM; this module instead calls
`SHPSSDK.requestDefense(url, body)` on a rooted device through the companion
LSPosed module ShopeeSignRPC (xposed-sign/) which exposes a local HTTP RPC on
port 28881 inside the Shopee process.  The LSPosed module is loaded only when
Shopee is running with SSL pinning bypassed by SSLKiller.
"""
from .signer import SignerError, ShopeeSigner

__all__ = ["ShopeeSigner", "SignerError"]
