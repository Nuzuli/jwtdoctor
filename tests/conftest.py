"""Helpers to mint dummy JWTs with the standard library only."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from typing import Any

NOW = 1_700_000_000  # fixed "now" so time checks are deterministic


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def make_token(
    payload: dict[str, Any] | None = None,
    header: dict[str, Any] | None = None,
    secret: str | None = "dummy-secret-for-tests",
    signature: str | None = None,
) -> str:
    """Build a token; by default a healthy HS256 one signed with a dummy secret."""
    if header is None:
        header = {"alg": "HS256", "typ": "JWT"}
    if payload is None:
        payload = {
            "iss": "https://example.com",
            "sub": "user-123",
            "aud": "my-app",
            "iat": NOW - 60,
            "exp": NOW + 3600,
        }
    head = b64(json.dumps(header).encode())
    body = b64(json.dumps(payload).encode())
    if signature is not None:
        return f"{head}.{body}.{signature}"
    if secret is None:
        return f"{head}.{body}."
    digest = {"HS256": hashlib.sha256, "HS384": hashlib.sha384,
              "HS512": hashlib.sha512}.get(str(header.get("alg")), hashlib.sha256)
    sig = hmac.new(secret.encode(), f"{head}.{body}".encode(), digest).digest()
    return f"{head}.{body}.{b64(sig)}"
