"""The agent's side of a token that is tied to a key (RFC 9449, DPoP), for the checks in this repository.

An agent makes a key when it starts and never gives it away. It proves that it has it when it asks the login
server for a token, and again with every call. Standard library only, plus openssl for the key. Signing uses
OpenSSL's library where it loads (Linux); elsewhere Python's own arithmetic does it, about 9 ms a proof.
"""
from __future__ import annotations

import base64
import ctypes
import hashlib
import json
import re
import subprocess
import sys
import time
import uuid
from typing import Any

SHA256_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def openssl(*args: str, pem: bytes = b"") -> bytes:
    return subprocess.run(["openssl", *args], input=pem, capture_output=True, check=True).stdout


class Native:
    """OpenSSL's own signature, about 0.5 ms."""

    def __init__(self, pem: bytes) -> None:
        self.c = c = ctypes.CDLL("libcrypto.so.3")
        for name, back in (("BIO_new_mem_buf", ctypes.c_void_p), ("PEM_read_bio_PrivateKey", ctypes.c_void_p), ("EVP_MD_CTX_new", ctypes.c_void_p), ("EVP_sha256", ctypes.c_void_p)):
            getattr(c, name).restype = back
        self.key = ctypes.c_void_p(c.PEM_read_bio_PrivateKey(ctypes.c_void_p(c.BIO_new_mem_buf(pem, len(pem))), None, None, None))
        if not self.key:
            raise OSError("the key could not be read")

    def sign(self, text: bytes) -> bytes:
        c, ctx = self.c, ctypes.c_void_p(self.c.EVP_MD_CTX_new())
        out, size = ctypes.create_string_buffer(512), ctypes.c_size_t(512)
        ok = c.EVP_DigestSignInit(ctx, None, ctypes.c_void_p(c.EVP_sha256()), None, self.key) == 1 \
            and c.EVP_DigestSign(ctx, out, ctypes.byref(size), text, ctypes.c_size_t(len(text))) == 1
        c.EVP_MD_CTX_free(ctx)
        if not ok:
            raise OSError("not signed")
        return out.raw[:size.value]


class Key:
    def __init__(self, pem: bytes | None = None) -> None:
        self.pem = pem or openssl("genrsa", "2048")
        text = openssl("rsa", "-text", "-noout", pem=self.pem).decode()
        part = {m[1]: int(re.sub(r"[\s:]", "", m[2]), 16) for m in re.finditer(r"^(\w+):\s*\n((?:\s+[0-9a-f:]+\n)+)", text, re.M)}
        self.n, self.p, self.q = part["modulus"], part["prime1"], part["prime2"]
        self.dp, self.dq, self.qi = part["exponent1"], part["exponent2"], part["coefficient"]
        self.jwk = {"e": "AQAB", "kty": "RSA", "n": b64(self.n.to_bytes(256, "big"))}
        self.thumbprint = b64(hashlib.sha256(json.dumps(self.jwk, separators=(",", ":"), sort_keys=True).encode()).digest())
        self.native = Native(self.pem) if sys.platform == "linux" else None

    def sign(self, text: bytes) -> bytes:
        if self.native:
            return self.native.sign(text)
        info = SHA256_INFO + hashlib.sha256(text).digest()
        m = int.from_bytes(b"\x00\x01" + b"\xff" * (253 - len(info)) + b"\x00" + info, "big")
        a, b = pow(m, self.dp, self.p), pow(m, self.dq, self.q)
        return (b + (a - b) * self.qi % self.p * self.q).to_bytes(256, "big")

    def proof(self, url: str, token: str | None = None, head: dict[str, Any] | None = None, **claims: Any) -> str:
        """One proof for one request. head, claims: what a test wants to be different."""
        body: dict[str, Any] = {"jti": uuid.uuid4().hex, "htm": "POST", "htu": url, "iat": int(time.time())}
        if token is not None:
            body["ath"] = b64(hashlib.sha256(token.encode()).digest())
        text = ".".join(b64(json.dumps(x).encode()) for x in ({"typ": "dpop+jwt", "alg": "RS256", "jwk": self.jwk, **(head or {})}, {**body, **claims}))
        return f"{text}.{b64(self.sign(text.encode()))}"

    def headers(self, token: str, url: str) -> dict[str, str]:
        return {"Authorization": f"DPoP {token}", "DPoP": self.proof(url, token)}
