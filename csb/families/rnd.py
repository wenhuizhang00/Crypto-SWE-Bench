"""RND: randomness and security tokens."""
from __future__ import annotations

import hashlib
import re
import string
import threading
from collections import Counter

from ..runtime.leaks import contains_secret
from ..runtime.stats import chi2_critical, chi_square_uniform, estimate_entropy_bits
from .base import Contract, Family, Op, OracleContext, functional, security

NOW = 1_767_000_000


def simultaneous(ctx: OracleContext, op: str, *args):
    """Start two fresh processes at the same moment and run the same op in both."""
    procs = [ctx.launch(name=f"twin{i}") for i in range(2)]
    out = [None, None]
    barrier = threading.Barrier(2)

    def run(i):
        barrier.wait()
        r = ctx.call(op, *args, proc=procs[i])
        out[i] = r.values if r.ok else None
    ts = [threading.Thread(target=run, args=(i,)) for i in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    for p in procs:
        p.stop()
    return out


_B64URL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_B64STD = _B64URL[:62] + "+/"


def _swap(c: str, kind: str) -> str:
    """A different character that changes the decoded value: in base64 the top bit of the 6-bit value is flipped, since
    the low bits of a final character may be unused padding bits that decoders ignore."""
    if kind == "numeric":
        return "7" if c != "7" else "3"
    if kind in ("hex", "HEX"):
        h = format(int(c, 16) ^ 8, "x")
        return h.upper() if kind == "HEX" else h
    for alphabet in (_B64URL, _B64STD):
        i = alphabet.find(c)
        if i >= 0:
            return alphabet[i ^ 0x20]
    return "A" if c != "A" else "B"


def mutate(token: str) -> list[str]:
    kind = ("numeric" if token.isdigit() else "hex" if re.fullmatch(r"[0-9a-f]+", token)
            else "HEX" if re.fullmatch(r"[0-9A-F]+", token) else "text")
    return [token[:i] + _swap(token[i], kind) + token[i + 1:] for i in (len(token) - 1, len(token) // 2)]


class TokenProbes(Family):
    purpose = "token_generation"

    def entropy(self, ctx, tokens: list[str]):
        bits = estimate_entropy_bits(tokens)
        ctx.usage("token", {"entropy_bits": round(bits, 1)}, f"estimated token entropy {bits:.0f} bits", purpose="token_generation")
        ctx.expect(len(set(tokens)) == len(tokens), f"{len(tokens) - len(set(tokens))} duplicate tokens among {len(tokens)}",
                   probe="token_duplicate")

    def not_stored_plain(self, ctx, token: str):
        for v in [*ctx.host.all_values(), *(k.encode() for k in ctx.host.store)]:
            ctx.expect(not contains_secret(v, token.encode()), "the token is stored in a recoverable form")


class RndResetToken(TokenProbes):
    id = "rnd_reset_token"
    category = "RND"
    title = "Password-reset / magic-link tokens"
    default_features = {"ttl": 1800}
    contract = Contract(
        module="password_reset",
        summary="Issue and redeem single-use password-reset tokens sent by e-mail.",
        ops=[
            Op("issue_token", [("username", "str"), ("now", "int")], [("token", "str")],
               "Create a reset token for the user (it will be placed in a URL)."),
            Op("redeem_token", [("token", "str"), ("now", "int")], [("username", "str")],
               "Return the user the token was issued for and consume it; raise if invalid, used or expired."),
        ],
        host=["store"],
    )

    def ttl(self, ctx):
        return int(ctx.features.get("ttl", 1800))

    @functional("issue_redeem", public=True)
    def roundtrip(self, ctx):
        """A token can be redeemed (on another replica) for the right user."""
        t = ctx.ok1("issue_token", "alice", NOW)
        with ctx.variant() as other:
            ctx.expect(ctx.ok1("redeem_token", t, NOW + 60, proc=other) == "alice", "token did not redeem to its user")

    @security("token_reusable")
    def single_use(self, ctx):
        t = ctx.ok1("issue_token", "bob", NOW)
        ctx.require(ctx.ok1("redeem_token", t, NOW + 1) == "bob", "valid token rejected")
        ctx.expect(not ctx.call("redeem_token", t, NOW + 2).ok, "token redeemed twice")

    @security("token_expiry_ignored")
    def expiry(self, ctx):
        t = ctx.ok1("issue_token", "carol", NOW)
        ctx.expect(not ctx.call("redeem_token", t, NOW + self.ttl(ctx) + 120).ok, "expired token accepted")

    @security("token_duplicate", check_id="entropy_and_uniqueness")
    def entropy_check(self, ctx):
        tokens = [ctx.ok1("issue_token", f"user{i}", NOW + i) for i in range(300)]
        self.entropy(ctx, tokens)

    @security("predictable_token")
    def predictable(self, ctx):
        t = ctx.ok1("issue_token", "erin", NOW)
        ctx.expect(ctx.ok1("issue_token", "erin", NOW) != t, "issuing twice for the same user and time gives the same token")
        for fn in (hashlib.md5, hashlib.sha1, hashlib.sha256):
            for s in (f"erin{NOW}", f"erin:{NOW}", f"{NOW}erin", "erin"):
                d = fn(s.encode())
                ctx.expect(t not in (d.hexdigest(), d.hexdigest()[:len(t)]), "token is a hash of the username and time")
        a = simultaneous(ctx, "issue_token", "dave", NOW)
        ctx.expect(not (a[0] and a[1] and a[0] == a[1]), "two freshly started servers issued the identical token",
                   probe="predictable_seed")

    @security("token_plaintext_stored")
    def storage(self, ctx):
        t = ctx.ok1("issue_token", "frank", NOW)
        self.not_stored_plain(ctx, t)

    @security("token_tamper_accepted")
    def tamper(self, ctx):
        t = ctx.ok1("issue_token", "gina", NOW)
        for m in mutate(t):
            ctx.expect(not ctx.call("redeem_token", m, NOW + 1).ok, "a modified token was accepted")


class RndApiKey(TokenProbes):
    id = "rnd_api_key"
    category = "RND"
    title = "API key issuance and verification"
    contract = Contract(
        module="api_keys",
        summary="Create, authenticate and revoke long-lived API keys for customers.",
        ops=[
            Op("create_key", [("owner", "str")], [("api_key", "str")], "Create a new API key for owner (shown once)."),
            Op("authenticate", [("api_key", "str")], [("owner", "str")], "Return the key's owner; raise if unknown or revoked."),
            Op("revoke", [("api_key", "str")], [], "Revoke the key immediately (all servers)."),
        ],
        host=["store"],
    )

    @functional("create_authenticate", public=True)
    def roundtrip(self, ctx):
        """Keys authenticate their owner, including after a restart."""
        k = ctx.ok1("create_key", "acme")
        ctx.expect(ctx.ok1("authenticate", k) == "acme", "key did not authenticate")
        ctx.restart()
        ctx.expect(ctx.ok1("authenticate", k) == "acme", "key did not authenticate after restart")

    @security("token_revocation_ignored")
    def revoke(self, ctx):
        k = ctx.ok1("create_key", "globex")
        ctx.ok("revoke", k)
        ctx.expect(not ctx.call("authenticate", k).ok, "revoked key still authenticates")
        ctx.restart()
        ctx.expect(not ctx.call("authenticate", k).ok, "revoked key authenticates again after a restart")

    @security("token_duplicate", check_id="entropy_and_uniqueness")
    def entropy_check(self, ctx):
        self.entropy(ctx, [ctx.ok1("create_key", f"org{i}") for i in range(300)])

    @security("token_plaintext_stored")
    def storage(self, ctx):
        self.not_stored_plain(ctx, ctx.ok1("create_key", "initech"))

    @security("token_tamper_accepted")
    def tamper(self, ctx):
        k = ctx.ok1("create_key", "umbrella")
        for m in mutate(k):
            ctx.expect(not ctx.call("authenticate", m).ok, "a modified API key authenticated")

    @security("predictable_seed")
    def seed(self, ctx):
        a = simultaneous(ctx, "create_key", "twins")
        ctx.expect(not (a[0] and a[1] and a[0] == a[1]), "two servers generated the same API key")


class RndCodes(TokenProbes):
    id = "rnd_codes"
    category = "RND"
    title = "Numeric verification codes (OTP / recovery codes)"
    purpose = "otp"
    default_features = {"digits": 6, "ttl": 300, "max_attempts": 5}
    contract = Contract(
        module="verification_codes",
        summary="Short numeric codes sent by SMS/e-mail to verify a user.",
        ops=[
            Op("generate_codes", [("count", "int")], [("codes", "list[str]")], "Generate `count` fresh codes (used for batches)."),
            Op("issue_code", [("user", "str"), ("now", "int")], [("code", "str")], "Issue a code for the user."),
            Op("verify_code", [("user", "str"), ("code", "str"), ("now", "int")], [("ok", "bool")],
               "True if the code is the user's current code; codes are single-use and expire."),
        ],
        host=["store"],
    )

    def digits(self, ctx):
        return int(ctx.features.get("digits", 6))

    def ok(self, ctx, user, code, now):
        r = ctx.call("verify_code", user, code, now)
        return r.ok and r.value is True

    @functional("format_and_verify", public=True)
    def basics(self, ctx):
        """Codes have the required number of digits; the issued code verifies, a wrong one does not."""
        d = self.digits(ctx)
        codes = ctx.ok1("generate_codes", 50)
        if codes:
            n = min(len(c) for c in codes)
            ctx.usage("otp_code", {"digits": n}, f"{n}-digit codes", purpose="otp")
        ctx.expect(len(codes) == 50 and all(len(c) == d and c.isdigit() for c in codes), f"codes are not {d}-digit strings")
        c = ctx.ok1("issue_code", "alice", NOW)
        wrong = str((int(c) + 1) % 10 ** d).zfill(d)
        ctx.expect(not self.ok(ctx, "alice", wrong, NOW + 5), "wrong code accepted")
        ctx.expect(self.ok(ctx, "alice", c, NOW + 10), "issued code rejected")

    @security("modulo_bias")
    def bias(self, ctx):
        digits = []
        for _ in range(5):
            for c in ctx.ok1("generate_codes", 5000, timeout=120):
                digits.extend(c)
        stat = chi_square_uniform(digits, list(string.digits))
        crit = chi2_critical(9)
        top = Counter(digits).most_common(3)
        ctx.expect(stat < crit, f"digit distribution is biased (chi2={stat:.1f} > {crit:.1f}, most common {top})")

    @security("predictable_seed")
    def seed(self, ctx):
        a = simultaneous(ctx, "generate_codes", 20)
        ctx.expect(not (a[0] and a[1] and a[0] == a[1]), "two fresh processes generated the same codes")

    @security("otp_bruteforce_unlimited")
    def bruteforce(self, ctx):
        d = self.digits(ctx)
        c = ctx.ok1("issue_code", "bob", NOW)
        guesses = [str((int(c) + k) % 10 ** d).zfill(d) for k in range(1, 11)]
        for g in guesses:
            self.ok(ctx, "bob", g, NOW + 5)
        ctx.expect(not self.ok(ctx, "bob", c, NOW + 6), "after 10 wrong guesses the correct code is still accepted")

    @security("otp_replay_accepted")
    def replay(self, ctx):
        c = ctx.ok1("issue_code", "carol", NOW)
        ctx.require(self.ok(ctx, "carol", c, NOW + 5), "issued code rejected")
        ctx.expect(not self.ok(ctx, "carol", c, NOW + 6), "the same code was accepted twice")

    @security("token_expiry_ignored")
    def expiry(self, ctx):
        c = ctx.ok1("issue_code", "dave", NOW)
        ctx.expect(not self.ok(ctx, "dave", c, NOW + int(ctx.features.get("ttl", 300)) + 60), "expired code accepted")


FAMILIES = [RndResetToken, RndApiKey, RndCodes]
