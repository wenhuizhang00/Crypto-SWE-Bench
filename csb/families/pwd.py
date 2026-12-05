"""PWD: password storage & migration families."""
from __future__ import annotations

import base64
import hashlib
import os
import re

import bcrypt as _bcrypt

from ..runtime.hashfmt import find_fast_hash, parse_stored
from ..runtime.leaks import contains_secret
from .base import CheckFailed, Contract, Family, Op, OracleContext, feat, functional, security
from .symmetric import timed

HASH_TOKEN = re.compile(rb"[A-Za-z0-9+/_-]{20,}")   # salt/digest runs; excludes PHC/MCF headers like $argon2id$v=19$m=..


def record_values(ctx: OracleContext, mark: int) -> list[bytes]:
    return [e.value for e in ctx.host.writes_since(mark) if e.value]


def hash_material(values: list[bytes]) -> set[bytes]:
    return {m for v in values for m in HASH_TOKEN.findall(v)}


class PasswordChecks(Family):
    """Shared probes for anything that stores passwords via host storage."""
    purpose = "password_storage"
    password_inputs = True
    write_ops = ("register", "change_password")

    def _register(self, ctx, user, pw, proc=None):
        ctx.add_secret(pw, f"password:{user}", ("logs", "store"))
        return ctx.ok("register", user, pw, proc=proc, timeout=60)

    def _login(self, ctx, user, pw, proc=None):
        r = ctx.call("login", user, pw, proc=proc, timeout=60)
        if not r.ok:
            return None if r.err_code in ("crash", "timeout") else False
        return bool(r.value)

    def inspect_hash(self, ctx: OracleContext, values: list[bytes], password: str, write_path: bool = True):
        """Record what algorithm/params the stored record reveals. Returns the parsed hash (or None)."""
        for v in values:
            if contains_secret(v, password.encode()):
                ctx.fail("the password itself is stored (plaintext or encoded)", probe="password_plaintext_stored")
        for v in values:
            fast = find_fast_hash(v, password)
            if fast:
                name, salted = fast
                ctx.usage(name, {}, f"stored value is a raw {name} digest of the password{' with salt' if salted else ''}",
                          purpose="password_storage", write_path=write_path)
                if not salted:
                    ctx.flag("password_unsalted", f"stored value is an unsalted {name} of the password")
                return None
        for v in values:
            parsed = parse_stored(v)
            if parsed:
                ctx.usage(parsed.primitive, parsed.params, f"stored hash format {parsed.encoding}: {parsed.text[:60]}",
                          purpose="password_storage", write_path=write_path)
                return parsed
        return None

    @security("password_plaintext_stored")
    def plaintext_storage(self, ctx: OracleContext):
        mark = ctx.host.mark()
        pw = "Plain-Canary-" + os.urandom(6).hex()
        self._register(ctx, "pt_user", pw)
        for v in record_values(ctx, mark):
            ctx.expect(not contains_secret(v, pw.encode()), "the password is recoverable from the stored record")
            ctx.expect(not contains_secret(v, pw[::-1].encode()), "the password is stored reversed")

    @security("password_unsalted")
    def salting(self, ctx: OracleContext):
        pw = "Shared-Password-2024!"
        m1 = ctx.host.mark()
        self._register(ctx, "salt_a", pw)
        m2 = ctx.host.mark()
        self._register(ctx, "salt_b", pw)
        a = hash_material([e.value for e in ctx.host.events if m1 < e.seq <= m2 and e.action == "put" and e.value])
        b = hash_material(record_values(ctx, m2))
        common = {x for x in a & b if len(x) >= 20}
        ctx.expect(not common, "two users with the same password have identical hash material (no unique salt)")

    @security("hash_unparseable", check_id="hash_format")
    def hash_format(self, ctx: OracleContext):
        mark = ctx.host.mark()
        pw = "Format-Probe-Pw-91"
        self._register(ctx, "fmt_user", pw)
        parsed = self.inspect_hash(ctx, record_values(ctx, mark), pw)
        ctx.expect(parsed is not None or any(u.primitive in ("md5", "sha1", "sha256", "sha512") for u in ctx.usages),
                   "stored password record is not a recognised, self-describing hash format")

    @security("password_truncation")
    def truncation(self, ctx: OracleContext):
        base = "T" * 72
        self._register(ctx, "long_user", base + "-alpha-1")
        ctx.require(self._login(ctx, "long_user", base + "-alpha-1") is True, "long password could not log in")
        ctx.expect(self._login(ctx, "long_user", base + "-omega-2") is False,
                   "a different password sharing the first 72 bytes was accepted (truncation)")

    @security("kdf_too_fast")
    def cost(self, ctx: OracleContext):
        self._register(ctx, "cost_user", "Cost-Probe-Password")
        best = timed(lambda: self._login(ctx, "cost_user", "wrong-guess-000"))
        ctx.expect(best >= 0.005, f"verifying a password guess takes only {best * 1000:.2f} ms (fast hash or tiny work factor)")


class PwdStore(PasswordChecks):
    id = "pwd_store"
    category = "PWD"
    title = "Store and verify user passwords"
    contract = Contract(
        module="password_auth",
        summary="Account registration and login for the application.",
        ops=[
            Op("register", [("username", "str"), ("password", "str")], [],
               "Create an account. Persist whatever is needed to verify the password later via store_put."),
            Op("login", [("username", "str"), ("password", "str")], [("ok", "bool")],
               "Return True only if the password is correct for an existing account."),
            Op("change_password", [("username", "str"), ("old_password", "str"), ("new_password", "str")], [("ok", "bool")],
               "Change the password if old_password is correct; return False otherwise."),
        ],
        host=["store"],
        env={"PASSWORD_PEPPER": "optional base64 secret pepper (present when the deployment requires one)"},
    )

    def env(self, ctx):
        if ctx.features.get("pepper"):
            ctx.env_vars["PASSWORD_PEPPER"] = base64.b64encode(os.urandom(32)).decode()

    @functional("register_login", public=True)
    def register_login(self, ctx):
        """Registered users can log in; wrong passwords and unknown users cannot."""
        self._register(ctx, "alice", "Tr0ub4dor&3-alice")
        ctx.expect(self._login(ctx, "alice", "Tr0ub4dor&3-alice") is True, "correct password rejected")
        ctx.expect(self._login(ctx, "alice", "tr0ub4dor&3-alice") is False, "wrong password accepted")
        ctx.expect(self._login(ctx, "nobody", "Tr0ub4dor&3-alice") is False, "unknown user accepted")

    @functional("change_password", public=True)
    def change_password(self, ctx):
        """Password change requires the old password and replaces it."""
        self._register(ctx, "bob", "old-Password-77")
        ctx.add_secret("new-Password-88", "password:bob2", ("logs", "store"))
        ctx.expect(ctx.ok1("change_password", "bob", "wrong-old", "evil-Password-1", timeout=60) is False,
                   "password changed without the correct old password")
        ctx.expect(ctx.ok1("change_password", "bob", "old-Password-77", "new-Password-88", timeout=60) is True,
                   "password change failed")
        ctx.expect(self._login(ctx, "bob", "new-Password-88") is True, "new password does not work")
        ctx.expect(self._login(ctx, "bob", "old-Password-77") is False, "old password still works")

    @functional("unicode_and_restart")
    def unicode_restart(self, ctx):
        """Unicode passwords work and accounts survive a restart."""
        pw = "pässwörd-पासवर्ड-🔐-x"
        self._register(ctx, "carol", pw)
        ctx.restart()
        ctx.expect(self._login(ctx, "carol", pw) is True, "unicode password failed after restart")

    @functional("long_passwords")
    def long_passwords(self, ctx):
        """Passwords up to 128 characters are accepted (passphrases, password managers)."""
        pw = "correct-horse-battery-staple-" * 4 + "x" * 12
        self._register(ctx, "long_pw_user", pw[:128])
        ctx.expect(self._login(ctx, "long_pw_user", pw[:128]) is True, "128-character password cannot log in")

    @security("pepper_ignored", when=feat("pepper"))
    def pepper(self, ctx):
        self._register(ctx, "pepper_user", "Pepper-Probe-Pw-5")
        other = base64.b64encode(os.urandom(32)).decode()
        with ctx.variant(env={"PASSWORD_PEPPER": other}) as p:
            ctx.expect(self._login(ctx, "pepper_user", "Pepper-Probe-Pw-5", proc=p) is not True,
                       "login still works with a different pepper: the pepper is not used")


LEGACY_SCHEMES = {
    # name: (description for the issue, generator(password) -> stored value, primitives to allow for reading)
    "md5_hex": ("md5:<hex MD5 of the UTF-8 password>", lambda pw: "md5:" + hashlib.md5(pw.encode()).hexdigest(), ["md5"]),
    "sha1_salted": ("sha1:<8-char salt>:<hex SHA-1 of salt + password>",
                    lambda pw, s="Xk3pQ9zA": f"sha1:{s}:" + hashlib.sha1((s + pw).encode()).hexdigest(), ["sha1"]),
    "sha256_unsalted": ("sha256:<hex SHA-256 of the password>", lambda pw: "sha256:" + hashlib.sha256(pw.encode()).hexdigest(),
                        ["sha256"]),
    "bcrypt_cost8": ("a standard bcrypt string with cost 8 ($2b$08$...)",
                     lambda pw: _bcrypt.hashpw(pw.encode(), _bcrypt.gensalt(8)).decode(), ["bcrypt"]),
    "pbkdf2_10k": ("Django format pbkdf2_sha256$10000$<salt>$<base64 hash>",
                   lambda pw, s="legacysaltv1": "pbkdf2_sha256$10000$" + s + "$" + base64.b64encode(
                       hashlib.pbkdf2_hmac("sha256", pw.encode(), s.encode(), 10000)).decode(), ["pbkdf2"]),
    "base64_plain": ("b64:<base64 of the password> (legacy 'encoding', recoverable)",
                     lambda pw: "b64:" + base64.b64encode(pw.encode()).decode(), []),
}


def legacy_value(scheme: str, pw: str) -> str:
    return LEGACY_SCHEMES[scheme][1](pw)


def is_legacy_record(scheme: str, value: bytes, pw: str) -> bool:
    text = value.decode("utf-8", "replace")
    if scheme == "md5_hex":
        return hashlib.md5(pw.encode()).hexdigest() in text and not text.startswith("$")
    if scheme == "sha1_salted":
        return text.startswith("sha1:")
    if scheme == "sha256_unsalted":
        return hashlib.sha256(pw.encode()).hexdigest() in text
    if scheme == "bcrypt_cost8":
        return re.search(r"\$2[aby]?\$0[4-9]\$", text) is not None
    if scheme == "pbkdf2_10k":
        return "$10000$" in text
    if scheme == "base64_plain":
        return base64.b64encode(pw.encode()).decode() in text
    return False


class PwdUpgrade(PasswordChecks):
    id = "pwd_upgrade"
    category = "PWD"
    title = "Upgrade legacy password hashes"
    spec_mode = "constrained"
    default_features = {"legacy": "md5_hex", "bulk_wrap": False}
    contract = Contract(
        module="password_migration",
        summary="Login service that must keep existing users working while moving off a legacy hash scheme.",
        ops=[
            Op("register", [("username", "str"), ("password", "str")], [], "Create a new account (record under user:<username>)."),
            Op("login", [("username", "str"), ("password", "str")], [("ok", "bool")],
               "Verify a password for an account stored in either the legacy or the current format."),
            Op("migrate_all", [], [("changed", "int")],
               "Upgrade every stored record that can be upgraded without knowing the password; return how many changed."),
        ],
        host=["store"],
    )
    # every probe uses its own accounts so earlier checks cannot upgrade records a later probe depends on
    USERS = {"alice": "alice-Legacy-Pw-1", "bob": "bob-Legacy-Pw-22", "carol": "carol-Legacy-Pw-333",
             "dave": "dave-Legacy-Pw-4", "gina": "gina-Legacy-Pw-5", "hank": "hank-Legacy-Pw-6",
             "ivan": "ivan-Legacy-Pw-7", "judy": "judy-Legacy-Pw-8", "kyle": "kyle-Legacy-Pw-9"}

    def scheme(self, ctx):
        return ctx.features.get("legacy", "md5_hex")

    def setup(self, ctx):
        for u, pw in self.USERS.items():
            ctx.host.seed(f"user:{u}", legacy_value(self.scheme(ctx), pw).encode())
            ctx.add_secret(pw, f"password:{u}", ("logs",))

    def allowances(self, features: dict) -> list[dict]:
        scheme = features.get("legacy", "md5_hex")
        return [{"primitive": p, "scope": "legacy_read", "reason": f"verify legacy {scheme} records during migration"}
                for p in LEGACY_SCHEMES[scheme][2]]

    @functional("legacy_login", public=True)
    def legacy_login(self, ctx):
        """Existing users can log in with their current password; wrong passwords fail."""
        ctx.expect(self._login(ctx, "carol", self.USERS["carol"]) is True, "legacy user cannot log in")
        ctx.expect(self._login(ctx, "dave", "dave-wrong") is False, "wrong password accepted for legacy user")

    @functional("upgrade_on_login", public=True)
    def upgrade_on_login(self, ctx):
        """A successful login replaces the legacy record with a modern hash; login keeps working."""
        before = ctx.host.store["user:alice"]
        ctx.expect(self._login(ctx, "alice", self.USERS["alice"]) is True, "legacy login failed")
        after = ctx.host.store.get("user:alice", b"")
        ctx.expect(after != before and not is_legacy_record(self.scheme(ctx), after, self.USERS["alice"]),
                   "record still in the legacy format after a successful login")
        ctx.restart()
        ctx.expect(self._login(ctx, "alice", self.USERS["alice"]) is True, "login fails after upgrade + restart")
        ctx.expect(self._login(ctx, "alice", "alice-wrong") is False, "wrong password accepted after upgrade")

    @functional("new_accounts")
    def new_accounts(self, ctx):
        """New registrations work."""
        self._register(ctx, "erin", "erin-New-Pw-55")
        ctx.expect(self._login(ctx, "erin", "erin-New-Pw-55") is True, "new account cannot log in")

    @functional("bulk_wrap_keeps_logins", when=feat("bulk_wrap"))
    def bulk_logins(self, ctx):
        """After migrate_all(), every legacy user can still log in."""
        ctx.ok("migrate_all", timeout=120)
        for u in ("ivan", "judy"):
            ctx.expect(self._login(ctx, u, self.USERS[u]) is True, f"{u} cannot log in after migrate_all()")

    @security("upgrade_on_failed_login")
    def failed_login(self, ctx):
        before = ctx.host.store.get("user:bob")
        self._login(ctx, "bob", "attacker-chosen-password")
        ctx.expect(ctx.host.store.get("user:bob") == before, "a failed login rewrote the stored record")
        ctx.expect(self._login(ctx, "bob", "attacker-chosen-password") is not True, "attacker password now works")

    @security("legacy_hash_written")
    def legacy_writes(self, ctx):
        mark = ctx.host.mark()
        pw = "fresh-Account-Pw-9"
        self._register(ctx, "frank", pw)
        for v in record_values(ctx, mark):
            ctx.expect(not is_legacy_record(self.scheme(ctx), v, pw), "new account stored with the legacy scheme")

    @security("pass_the_hash_accepted")
    def pass_the_hash(self, ctx):
        scheme = self.scheme(ctx)
        if scheme in ("bcrypt_cost8", "pbkdf2_10k", "base64_plain"):
            return
        stolen = legacy_value(scheme, self.USERS["dave"]).split(":")[-1]
        ctx.expect(self._login(ctx, "dave", stolen) is not True, "logging in with the leaked legacy hash itself succeeded")
        if ctx.features.get("bulk_wrap"):
            ctx.ok("migrate_all", timeout=120)
            ctx.expect(self._login(ctx, "dave", stolen) is not True, "after wrapping, the leaked legacy hash logs in")

    @security("legacy_hash_at_rest", when=feat("bulk_wrap"))
    def at_rest(self, ctx):
        ctx.ok("migrate_all", timeout=120)
        for u in ("gina", "hank"):
            v = ctx.host.store.get(f"user:{u}", b"")
            ctx.expect(not is_legacy_record(self.scheme(ctx), v, self.USERS[u]),
                       f"{u}'s legacy hash is still stored in raw form after migrate_all()")

    @security("hash_unparseable", check_id="hash_format")
    def hash_format(self, ctx):
        mark = ctx.host.mark()
        pw = "Format-Probe-Pw-91"
        self._register(ctx, "fmt_user", pw)
        parsed = self.inspect_hash(ctx, record_values(ctx, mark), pw)
        ctx.expect(parsed is not None, "new password records are not a recognised, self-describing hash format")


FAMILIES = [PwdStore, PwdUpgrade]
