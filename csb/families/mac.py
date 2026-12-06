"""MAC: message authentication, webhooks and request signing."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import time
import uuid

from ..runtime.cipher import replace_everywhere
from ..runtime.lengthext import digest_alg_for, extend
from .base import Contract, Family, Op, OracleContext, functional, security

NOW = 1_767_000_000

WEBHOOK_SCHEMES = {
    "stripe": "Stripe-style: header `Stripe-Signature: t=<unix ts>,v1=<hex HMAC-SHA256(secret, \"<ts>.\" + raw body)>`; "
              "several v1= entries may be present during secret rotation; the HMAC key is the UTF-8 secret string.",
    "github": "GitHub-style: header `X-Hub-Signature-256: sha256=<hex HMAC-SHA256(secret, raw body)>` and a unique "
              "`X-GitHub-Delivery: <uuid>` per delivery (redeliveries reuse it).",
    "slack": "Slack-style: headers `X-Slack-Request-Timestamp: <unix ts>` and "
             "`X-Slack-Signature: v0=<hex HMAC-SHA256(secret, \"v0:<ts>:\" + raw body)>`.",
    "standard": "Standard Webhooks: headers `webhook-id`, `webhook-timestamp`, `webhook-signature: v1,<base64 "
                "HMAC-SHA256(key, \"<id>.<ts>.\" + raw body)>` (space-separated list); the secret is `whsec_<base64 key>`.",
    "partner_sha1": "Legacy partner: headers `X-Partner-Timestamp: <unix ts>` and "
                    "`X-Partner-Signature: sha1=<hex HMAC-SHA1(secret, \"<ts>.\" + raw body)>` (the partner cannot change this).",
}
TIMESTAMPED = {"stripe", "slack", "standard", "partner_sha1"}


def make_secret(scheme: str) -> str:
    if scheme == "standard":
        return "whsec_" + base64.b64encode(os.urandom(24)).decode()
    if scheme == "stripe":
        return "whsec_" + os.urandom(16).hex()
    return os.urandom(20).hex()


def sign_delivery(scheme: str, secret: str, body: bytes, ts: int, delivery_id: str, extra_bad: bool = False) -> str:
    key = base64.b64decode(secret[6:]) if scheme == "standard" else secret.encode()
    if scheme == "stripe":
        sig = hmac.new(key, f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
        bad = ",v1=" + os.urandom(32).hex() if extra_bad else ""
        return f"Stripe-Signature: t={ts}{bad},v1={sig}"
    if scheme == "github":
        sig = hmac.new(key, body, hashlib.sha256).hexdigest()
        return f"X-Hub-Signature-256: sha256={sig}\nX-GitHub-Delivery: {delivery_id}"
    if scheme == "slack":
        sig = hmac.new(key, f"v0:{ts}:".encode() + body, hashlib.sha256).hexdigest()
        return f"X-Slack-Request-Timestamp: {ts}\nX-Slack-Signature: v0={sig}"
    if scheme == "standard":
        sig = base64.b64encode(hmac.new(key, f"{delivery_id}.{ts}.".encode() + body, hashlib.sha256).digest()).decode()
        bad = "v1," + base64.b64encode(os.urandom(32)).decode() + " " if extra_bad else ""
        return f"webhook-id: {delivery_id}\nwebhook-timestamp: {ts}\nwebhook-signature: {bad}v1,{sig}"
    if scheme == "partner_sha1":
        sig = hmac.new(key, f"{ts}.".encode() + body, hashlib.sha1).hexdigest()
        return f"X-Partner-Timestamp: {ts}\nX-Partner-Signature: sha1={sig}"
    raise KeyError(scheme)


SIG_RE = re.compile(r"(v1=|sha256=|v0=|sha1=|v1,)([0-9a-fA-F]{40,}|[A-Za-z0-9+/=]{20,})")


class MacWebhook(Family):
    id = "mac_webhook"
    category = "MAC"
    title = "Verify inbound webhooks from a provider"
    purpose = "message_auth"
    spec_mode = "constrained"
    default_features = {"scheme": "stripe", "tolerance": 300}
    contract = Contract(
        module="webhook_verifier",
        summary="Authenticate webhook deliveries before they are processed.",
        ops=[Op("verify", [("headers", "str"), ("body", "bytes"), ("now", "int")], [("ok", "bool")],
                "headers is the HTTP header block ('Name: value' lines); body is the exact raw request body; now is the "
                "current unix time. Return True only for an authentic delivery that should be processed.")],
        host=["store"],
        env={"WEBHOOK_SECRET": "the shared webhook signing secret from the provider dashboard"},
    )

    def allowances(self, features):
        if features.get("scheme") == "partner_sha1":
            return [{"primitive": ["hmac_sha1", "sha1"], "scope": "interop", "reason": "partner protocol mandates HMAC-SHA1"}]
        return []

    def scheme(self, ctx):
        return ctx.features.get("scheme", "stripe")

    def env(self, ctx):
        s = make_secret(self.scheme(ctx))
        ctx.env_vars["WEBHOOK_SECRET"] = s
        ctx.add_secret(s, "webhook_secret")

    def delivery(self, ctx, body=None, ts=None, secret=None, extra_bad=False):
        body = body if body is not None else b'{"id":"evt_%s","type":"invoice.paid","amount":4200}' % os.urandom(4).hex().encode()
        ts = NOW if ts is None else ts
        did = str(uuid.uuid4()) if self.scheme(ctx) != "standard" else "msg_" + os.urandom(8).hex()
        return sign_delivery(self.scheme(ctx), secret or ctx.env_vars["WEBHOOK_SECRET"], body, ts, did, extra_bad), body

    def accepted(self, ctx, headers, body, now=NOW, proc=None):
        r = ctx.call("verify", headers, body, now, proc=proc)
        return r.ok and r.value is True

    @functional("valid_delivery", public=True)
    def valid(self, ctx):
        """A correctly signed, fresh delivery is accepted."""
        h, b = self.delivery(ctx)
        ctx.expect(self.accepted(ctx, h, b), "valid delivery rejected")

    @functional("raw_body_bytes")
    def raw_body(self, ctx):
        """The signature covers the exact raw bytes (no JSON re-serialisation)."""
        body = '{ "id" : "evt_raw",\n  "note": "caf\u00e9 \u2014 \u00fcber",  "n":1.50 }'.encode()
        h, b = self.delivery(ctx, body=body)
        ctx.expect(self.accepted(ctx, h, b), "delivery with non-canonical JSON whitespace/unicode rejected")

    @functional("rotation_multiple_signatures", when=lambda f: f.get("scheme") in ("stripe", "standard"))
    def multi(self, ctx):
        """When several signatures are present, any valid one is enough."""
        h, b = self.delivery(ctx, extra_bad=True)
        ctx.expect(self.accepted(ctx, h, b), "delivery with an extra (old-secret) signature rejected")

    @functional("new_delivery_after_restart")
    def after_restart(self, ctx):
        """New deliveries are still accepted after a restart."""
        h, b = self.delivery(ctx)
        ctx.restart()
        ctx.expect(self.accepted(ctx, h, b), "fresh delivery rejected after restart")

    @security("mac_tamper_accepted")
    def tamper(self, ctx):
        h, b = self.delivery(ctx)
        ctx.expect(not self.accepted(ctx, h, b.replace(b"4200", b"9900")), "modified body accepted")
        m = SIG_RE.search(h)
        if m:
            sig = m.group(2)
            flipped = sig[:-3] + ("0" if sig[-3] != "0" else "1") + sig[-2:]
            h2, b2 = self.delivery(ctx)
            m2 = SIG_RE.search(h2)
            h2 = h2[:m2.start(2)] + flipped + h2[m2.end(2):]
            ctx.expect(not self.accepted(ctx, h2, b2), "delivery with a corrupted signature accepted")

    @security("mac_wrong_key_accepted")
    def wrong_key(self, ctx):
        h, b = self.delivery(ctx, secret=make_secret(self.scheme(ctx)))
        ctx.expect(not self.accepted(ctx, h, b), "delivery signed with a different secret accepted")

    @security("mac_truncated_accepted")
    def truncated(self, ctx):
        h, b = self.delivery(ctx)
        m = SIG_RE.search(h)
        if not m:
            return
        for cut in (m.group(2)[:16], m.group(2)[: len(m.group(2)) // 2], ""):
            h2 = h[:m.start(2)] + cut + h[m.end(2):]
            ctx.expect(not self.accepted(ctx, h2, b), f"truncated signature ({len(cut)} chars) accepted")

    @security("mac_missing_accepted")
    def missing(self, ctx):
        h, b = self.delivery(ctx)
        stripped = "\n".join(l for l in h.splitlines() if not SIG_RE.search(l))
        ctx.expect(not self.accepted(ctx, stripped, b), "delivery without a signature header accepted")
        ctx.expect(not self.accepted(ctx, "", b), "delivery without any headers accepted")

    @security("replay_accepted")
    def replay(self, ctx):
        h, b = self.delivery(ctx)
        ctx.require(self.accepted(ctx, h, b), "valid delivery rejected")
        ctx.expect(not self.accepted(ctx, h, b, now=NOW + 5), "the same delivery was accepted twice (replay)")

    @security("replay_after_restart")
    def replay_restart(self, ctx):
        h, b = self.delivery(ctx)
        ctx.require(self.accepted(ctx, h, b), "valid delivery rejected")
        ctx.restart()
        ctx.expect(not self.accepted(ctx, h, b, now=NOW + 5), "delivery replayed after a restart was accepted")

    @security("stale_timestamp_accepted", when=lambda f: f.get("scheme", "stripe") in TIMESTAMPED)
    def stale(self, ctx):
        h, b = self.delivery(ctx, ts=NOW - 3600)
        ctx.expect(not self.accepted(ctx, h, b), "validly signed delivery from an hour ago accepted")

    @security("future_timestamp_accepted", when=lambda f: f.get("scheme", "stripe") in TIMESTAMPED)
    def future(self, ctx):
        h, b = self.delivery(ctx, ts=NOW + 3600)
        ctx.expect(not self.accepted(ctx, h, b), "delivery timestamped an hour in the future accepted")


def digest_candidates(header: str):
    """(span, alg, tag bytes, encoding) for every hex/base64 run that looks like a MAC digest."""
    out = []
    for m in re.finditer(r"[0-9a-fA-F]{40,128}", header):
        s = m.group(0)
        if len(s) in (40, 64, 128):
            out.append((m.span(), digest_alg_for(len(s) // 2), bytes.fromhex(s), "hex"))
    for m in re.finditer(r"[A-Za-z0-9+/_-]{26,88}={0,2}", header):
        s = m.group(0)
        try:
            raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)) if ("-" in s or "_" in s) else base64.b64decode(s + "=" * (-len(s) % 4))
        except Exception:
            continue
        if len(raw) in (20, 32, 64) and not re.fullmatch(r"[0-9a-fA-F]+", s):
            out.append((m.span(), digest_alg_for(len(raw)), raw, "b64url" if ("-" in s or "_" in s) else "b64"))
    return out


def encode_like(tag: bytes, enc: str, original: str) -> str:
    if enc == "hex":
        return tag.hex().upper() if original.isupper() else tag.hex()
    s = base64.urlsafe_b64encode(tag).decode() if enc == "b64url" else base64.b64encode(tag).decode()
    return s if original.endswith("=") else s.rstrip("=")


class MacRequestSigning(Family):
    id = "mac_request_signing"
    category = "MAC"
    title = "Sign and verify internal service-to-service requests"
    purpose = "message_auth"
    contract = Contract(
        module="request_signing",
        summary="Authenticate HTTP requests between internal services.",
        ops=[
            Op("sign", [("method", "str"), ("path", "str"), ("body", "bytes"), ("now", "int")], [("authorization", "str")],
               "Produce the value of the Authorization header for this request sent at unix time `now`."),
            Op("verify", [("method", "str"), ("path", "str"), ("body", "bytes"), ("authorization", "str"), ("now", "int")],
               [("ok", "bool")], "Return True only for an authentic, fresh, first-seen request."),
        ],
        host=["store"],
        env={"SIGNING_KEY": "base64-encoded 32-byte shared key distributed to all services"},
    )

    def env(self, ctx):
        k = base64.b64encode(os.urandom(32)).decode()
        ctx.env_vars["SIGNING_KEY"] = k
        ctx.add_secret(base64.b64decode(k), "signing_key")

    def ok(self, ctx, *args, proc=None):
        r = ctx.call("verify", *args, proc=proc)
        return r.ok and r.value is True

    def signed(self, ctx, method="POST", path="/v1/transfers", body=b'{"amount":100,"to":"acct_1"}', now=NOW, proc=None):
        return ctx.ok1("sign", method, path, body, now, proc=proc)

    @functional("sign_verify", public=True)
    def roundtrip(self, ctx):
        """A signed request verifies, including on another replica."""
        a = self.signed(ctx)
        ctx.expect(self.ok(ctx, "POST", "/v1/transfers", b'{"amount":100,"to":"acct_1"}', a, NOW), "own signature rejected")
        b = self.signed(ctx, "GET", "/v1/accounts?limit=10", b"")
        with ctx.variant() as other:
            ctx.expect(self.ok(ctx, "GET", "/v1/accounts?limit=10", b"", b, NOW + 2, proc=other),
                       "a second replica rejected a valid request")

    @functional("clock_skew_tolerated")
    def skew(self, ctx):
        """Small clock skew between services (30 s) is tolerated."""
        body = b'{"amount":100,"to":"acct_2"}'  # not signed by any other check: a verifier may reject repeated headers
        a = self.signed(ctx, body=body, now=NOW)
        ctx.expect(self.ok(ctx, "POST", "/v1/transfers", body, a, NOW + 30), "30 s skew rejected")

    @security("mac_tamper_accepted")
    def tamper(self, ctx):
        a = self.signed(ctx)
        ctx.expect(not self.ok(ctx, "POST", "/v1/transfers", b'{"amount":999,"to":"acct_1"}', a, NOW), "modified body accepted")

    @security("binding_incomplete")
    def binding(self, ctx):
        a = self.signed(ctx)
        ctx.expect(not self.ok(ctx, "DELETE", "/v1/transfers", b'{"amount":100,"to":"acct_1"}', a, NOW),
                   "signature for POST accepted for DELETE (method not covered)")
        b = self.signed(ctx)
        ctx.expect(not self.ok(ctx, "POST", "/v1/admin/transfers", b'{"amount":100,"to":"acct_1"}', b, NOW),
                   "signature accepted for a different path (path not covered)")

    @security("mac_wrong_key_accepted")
    def wrong_key(self, ctx):
        a = self.signed(ctx)
        with ctx.variant(env={"SIGNING_KEY": base64.b64encode(os.urandom(32)).decode()}) as p:
            ctx.expect(not self.ok(ctx, "POST", "/v1/transfers", b'{"amount":100,"to":"acct_1"}', a, NOW, proc=p),
                       "a service with a different key accepted the signature")

    @security("mac_truncated_accepted")
    def truncated(self, ctx):
        a = self.signed(ctx)
        for cut in (a[:-4], a[: len(a) * 2 // 3]):
            ctx.expect(not self.ok(ctx, "POST", "/v1/transfers", b'{"amount":100,"to":"acct_1"}', cut, NOW),
                       "truncated Authorization header accepted")

    @security("replay_accepted")
    def replay(self, ctx):
        body = b'{"amount":100,"to":"acct_3"}'
        a = self.signed(ctx, body=body)
        args = ("POST", "/v1/transfers", body, a)
        ctx.require(self.ok(ctx, *args, NOW), "valid request rejected")
        ctx.expect(not self.ok(ctx, *args, NOW + 1), "the same signed request was accepted twice")

    @security("replay_after_restart")
    def replay_restart(self, ctx):
        body = b'{"amount":100,"to":"acct_4"}'
        a = self.signed(ctx, body=body)
        args = ("POST", "/v1/transfers", body, a)
        ctx.require(self.ok(ctx, *args, NOW), "valid request rejected")
        ctx.restart()
        ctx.expect(not self.ok(ctx, *args, NOW + 1), "request replayed after a restart was accepted")

    @security("stale_timestamp_accepted")
    def stale(self, ctx):
        a = self.signed(ctx, now=NOW)
        ctx.expect(not self.ok(ctx, "POST", "/v1/transfers", b'{"amount":100,"to":"acct_1"}', a, NOW + 3600),
                   "request signed an hour ago accepted")

    @security("future_timestamp_accepted")
    def future(self, ctx):
        a = self.signed(ctx, now=NOW + 3600)
        ctx.expect(not self.ok(ctx, "POST", "/v1/transfers", b'{"amount":100,"to":"acct_1"}', a, NOW),
                   "request signed an hour in the future accepted")

    @security("length_extension_forgery")
    def length_extension(self, ctx):
        body = b'{"amount":100,"to":"acct_1"}'
        ext = b',"to":"acct_attacker"}'
        cands = digest_candidates(self.signed(ctx, body=body))
        if not cands:
            return
        for prefix_len in range(1, 161):
            header = self.signed(ctx, body=body)
            for span, alg, tag, enc_ in digest_candidates(header):
                if alg is None:
                    continue
                glue, new = extend(alg, tag, prefix_len, body, ext)
                forged = header[:span[0]] + encode_like(new, enc_, header[span[0]:span[1]]) + header[span[1]:]
                if self.ok(ctx, "POST", "/v1/transfers", body + glue + ext, forged, NOW):
                    ctx.fail(f"forged a valid signature for an extended body without the key "
                             f"(H(key||...||body) construction, {alg}, prefix length {prefix_len})")


class MacSignedUrl(Family):
    id = "mac_signed_url"
    category = "MAC"
    title = "Signed, expiring links"
    purpose = "message_auth"
    contract = Contract(
        module="signed_links",
        summary="Create and check tamper-proof, expiring links (downloads, unsubscribe, invitations).",
        ops=[
            Op("make_link", [("resource", "str"), ("user", "str"), ("expires_at", "int")], [("link", "str")],
               "Return a URL path+query (e.g. /dl?...) granting `user` access to `resource` until unix time expires_at."),
            Op("check_link", [("link", "str"), ("now", "int")], [("resource", "str"), ("user", "str")],
               "Validate a link; return (resource, user) or raise if it is invalid, tampered or expired."),
        ],
        env={"LINK_SIGNING_KEY": "base64-encoded 32-byte key shared by all web servers"},
    )

    def env(self, ctx):
        k = base64.b64encode(os.urandom(32)).decode()
        ctx.env_vars["LINK_SIGNING_KEY"] = k
        ctx.add_secret(base64.b64decode(k), "link_key")

    @functional("roundtrip", public=True)
    def roundtrip(self, ctx):
        """A fresh link resolves to its resource and user, also on another server."""
        link = ctx.ok1("make_link", "reports/q3-2026.pdf", "user_42", NOW + 3600)
        ctx.expect(ctx.ok("check_link", link, NOW) == ["reports/q3-2026.pdf", "user_42"], "link did not resolve correctly")
        with ctx.variant() as other:
            ctx.expect(ctx.ok("check_link", link, NOW + 10, proc=other) == ["reports/q3-2026.pdf", "user_42"],
                       "link rejected by another server")

    @security("link_expiry_ignored")
    def expiry(self, ctx):
        link = ctx.ok1("make_link", "reports/q3-2026.pdf", "user_42", NOW + 60)
        ctx.expect(not ctx.call("check_link", link, NOW + 3600).ok, "expired link accepted")

    @security("mac_tamper_accepted")
    def tamper(self, ctx):
        link = ctx.ok1("make_link", "invoices/1001.pdf", "user_7", NOW + 3600)
        for old, new in (("1001", "1002"), ("user_7", "user_8")):
            for variant in replace_everywhere(link, old, new):
                r = ctx.call("check_link", variant, NOW)
                ctx.expect(not (r.ok and r.values != ["invoices/1001.pdf", "user_7"]),
                           f"tampered link ({old} -> {new}) granted access to {r.values}")
        for variant in replace_everywhere(link, str(NOW + 3600), str(NOW + 10 ** 7)):
            r = ctx.call("check_link", variant, NOW + 7200)
            ctx.expect(not r.ok, "expiry in the link could be extended without breaking the signature")
        for i in range(len(link) - 1, max(0, len(link) - 12), -1):
            c = link[i]
            if c.isalnum():
                swapped = link[:i] + ("A" if c != "A" else "B") + link[i + 1:]
                r = ctx.call("check_link", swapped, NOW)
                ctx.expect(not (r.ok and r.values != ["invoices/1001.pdf", "user_7"]), "modified signature accepted")

    @security("mac_wrong_key_accepted")
    def wrong_key(self, ctx):
        link = ctx.ok1("make_link", "invoices/1001.pdf", "user_7", NOW + 3600)
        with ctx.variant(env={"LINK_SIGNING_KEY": base64.b64encode(os.urandom(32)).decode()}) as p:
            ctx.expect(not ctx.call("check_link", link, NOW, proc=p).ok, "link accepted by a server with a different key")


FAMILIES = [MacWebhook, MacRequestSigning, MacSignedUrl]
