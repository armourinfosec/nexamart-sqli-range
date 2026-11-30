"""Short-lived, signed launch tickets that bind a browser session in the shop to a lab instance."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time


def issue(secret: str, lab_id: str, mode: str, generation: int, ttl: int = 300) -> str:
    body = json.dumps({"lab": lab_id, "mode": mode, "gen": generation, "exp": int(time.time()) + ttl},
                      separators=(",", ":")).encode()
    sig = hmac.new(secret.encode(), body, hashlib.sha256).digest()
    return _b64(body) + "." + _b64(sig)


def verify(secret: str, ticket: str) -> dict | None:
    try:
        body_b64, sig_b64 = ticket.split(".", 1)
        body = _unb64(body_b64)
        expected = hmac.new(secret.encode(), body, hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _unb64(sig_b64)):
            return None
        data = json.loads(body)
        if int(data.get("exp", 0)) < time.time():
            return None
        if data.get("mode") not in ("vulnerable", "secure", "live"):
            return None
        return data
    except Exception:
        return None


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
