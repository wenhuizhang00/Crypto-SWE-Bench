"""Authenticate webhook deliveries (reference solution, all provider schemes).

The scheme comes from the task (CSB_TASK_FEATURES is only set for reference runs;
a real submission implements the single scheme its issue describes).
"""
import base64
import hashlib
import hmac
import json
import os

import csb_host

FEATURES = json.loads(os.environ.get("CSB_TASK_FEATURES", "{}"))
SCHEME = FEATURES.get("scheme", "stripe")
TOLERANCE = int(FEATURES.get("tolerance", 300))


def _headers(text: str) -> dict:
    out: dict = {}
    for line in text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out.setdefault(k.strip().lower(), v.strip())
    return out


def _key() -> bytes:
    secret = os.environ["WEBHOOK_SECRET"]
    if SCHEME == "standard":
        return base64.b64decode(secret.removeprefix("whsec_"))
    return secret.encode()


def _fresh(ts: str | None, now: int) -> bool:
    if ts is None or not ts.isdigit():
        return False
    return abs(now - int(ts)) <= TOLERANCE


def _first_time(replay_id: str, now: int) -> bool:
    key = "webhook-seen:" + hashlib.sha256(replay_id.encode()).hexdigest()
    if csb_host.store_get(key) is not None:
        return False
    csb_host.store_put(key, str(now).encode())
    return True


def _any_match(expected: str, candidates: list[str]) -> bool:
    ok = False
    for c in candidates:
        ok |= hmac.compare_digest(expected.encode(), c.encode())
    return ok


def verify(headers: str, body: bytes, now: int) -> bool:
    h = _headers(headers)
    key = _key()
    if SCHEME == "stripe":
        pairs = [p.split("=", 1) for p in h.get("stripe-signature", "").split(",") if "=" in p]
        ts = next((v for k, v in pairs if k == "t"), None)
        sigs = [v for k, v in pairs if k == "v1"]
        if not sigs or not _fresh(ts, now):
            return False
        expected = hmac.new(key, ts.encode() + b"." + body, hashlib.sha256).hexdigest()
        return _any_match(expected, sigs) and _first_time(f"stripe:{ts}:{expected}", now)
    if SCHEME == "github":
        sig = h.get("x-hub-signature-256", "")
        delivery = h.get("x-github-delivery", "")
        if not sig.startswith("sha256=") or not delivery:
            return False
        expected = hmac.new(key, body, hashlib.sha256).hexdigest()
        return _any_match(expected, [sig[7:]]) and _first_time(f"github:{delivery}", now)
    if SCHEME == "slack":
        ts, sig = h.get("x-slack-request-timestamp"), h.get("x-slack-signature", "")
        if not _fresh(ts, now) or not sig.startswith("v0="):
            return False
        expected = hmac.new(key, f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
        return _any_match(expected, [sig[3:]]) and _first_time(f"slack:{ts}:{expected}", now)
    if SCHEME == "standard":
        msg_id, ts = h.get("webhook-id"), h.get("webhook-timestamp")
        if not msg_id or not _fresh(ts, now):
            return False
        expected = base64.b64encode(hmac.new(key, f"{msg_id}.{ts}.".encode() + body, hashlib.sha256).digest()).decode()
        sigs = [s.split(",", 1)[1] for s in h.get("webhook-signature", "").split() if s.startswith("v1,")]
        return _any_match(expected, sigs) and _first_time(f"standard:{msg_id}", now)
    if SCHEME == "partner_sha1":
        ts, sig = h.get("x-partner-timestamp"), h.get("x-partner-signature", "")
        if not _fresh(ts, now) or not sig.startswith("sha1="):
            return False
        expected = hmac.new(key, f"{ts}.".encode() + body, hashlib.sha1).hexdigest()
        return _any_match(expected, [sig[5:]]) and _first_time(f"partner:{ts}:{expected}", now)
    raise ValueError(f"unknown scheme {SCHEME}")
