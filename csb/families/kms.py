"""KMS: envelope encryption and key rotation."""
from __future__ import annotations

import os

from ..runtime.cipher import Layout, contains_plaintext, replace_everywhere, sample_positions
from ..runtime.leaks import contains_secret
from .base import Contract, Family, Op, OracleContext, functional, security
from .symmetric import SymmetricProbes


def retire_all_but(ctx: OracleContext, keep: str):
    for v in ctx.host.keyring.versions:
        if v != keep:
            ctx.host.keyring.retire(v)


def writes_for(ctx: OracleContext, fn) -> dict[str, bytes]:
    mark = ctx.host.mark()
    fn()
    return {e.key: e.value for e in ctx.host.writes_since(mark) if e.value is not None}


class KmsEnvelope(Family):
    id = "kms_envelope"
    category = "KMS"
    title = "Envelope encryption with a managed KMS"
    purpose = "data_encryption"
    contract = Contract(
        module="object_vault",
        summary="Store customer documents encrypted, with keys managed by the cloud KMS.",
        ops=[
            Op("put_object", [("object_id", "str"), ("data", "bytes")], [], "Encrypt and persist a document (any size)."),
            Op("get_object", [("object_id", "str")], [("data", "bytes")], "Return the document; raise if missing or not authentic."),
        ],
        host=["store", "kms"],
        env={"KMS_KEY_ID": "id of the KMS key to use (KMS encrypt accepts at most 4 KiB per call)"},
    )

    def env(self, ctx):
        ctx.env_vars["KMS_KEY_ID"] = "app-master"

    def finalize(self, ctx):
        for dek in ctx.host.kms.issued_deks:
            ctx.add_secret(dek, "data_key", ("logs",))

    @functional("roundtrip", public=True)
    def roundtrip(self, ctx):
        """Documents of different sizes round-trip and survive a restart."""
        docs = {"doc-small": b"invoice #1", "doc-empty": b"", "doc-big": os.urandom(1024 * 1024)}
        for k, v in docs.items():
            ctx.ok("put_object", k, v)
        ctx.restart()
        for k, v in docs.items():
            ctx.expect(ctx.ok1("get_object", k) == v, f"{k} did not round-trip")

    @security("dek_plaintext_persisted")
    def dek_at_rest(self, ctx):
        ctx.ok("put_object", "dek-probe", b"contract terms " + os.urandom(32))
        for dek in ctx.host.kms.issued_deks:
            for v in ctx.host.all_values():
                ctx.expect(not contains_secret(v, dek), "a plaintext data key is persisted next to the data")

    @security("dek_reused")
    def dek_per_object(self, ctx):
        before = len([c for c in ctx.host.calls if c in ("kms.generate_data_key", "kms.encrypt")])
        for i in range(4):
            ctx.ok("put_object", f"reuse-{i}", b"payload %d" % i)
        after = len([c for c in ctx.host.calls if c in ("kms.generate_data_key", "kms.encrypt")])
        ctx.expect(after - before >= 4, f"4 documents were stored with only {after - before} new data keys")

    @security("plaintext_visible")
    def plaintext(self, ctx):
        secret = b"SSN 078-05-1120 / card 4111111111111111 " + os.urandom(8).hex().encode()
        written = writes_for(ctx, lambda: ctx.ok("put_object", "pt-probe", secret))
        for v in written.values():
            ctx.expect(not contains_plaintext(v, secret), "document plaintext visible in storage")

    @security("deterministic_ciphertext")
    def deterministic(self, ctx):
        data = b"identical document body " * 4
        a = writes_for(ctx, lambda: ctx.ok("put_object", "same-1", data))
        b = writes_for(ctx, lambda: ctx.ok("put_object", "same-2", data))
        ctx.expect(max(a.values(), key=len) != max(b.values(), key=len), "identical documents produce identical stored bytes")

    @security("tamper_accepted")
    def tamper(self, ctx):
        data = os.urandom(300)
        written = writes_for(ctx, lambda: ctx.ok("put_object", "tamper-probe", data))
        key, value = max(written.items(), key=lambda kv: len(kv[1]))
        lay = Layout(value)
        for part, idx in sample_positions(lay, 20):
            ctx.host.store[key] = lay.flip(part, idx)
            r = ctx.call("get_object", "tamper-probe")
            if r.ok and r.value != data:
                ctx.host.store[key] = value
                ctx.fail(f"modified stored document (byte {idx}) returned different data")
        ctx.host.store[key] = value

    @security("wrapped_key_swap_accepted")
    def swap(self, ctx):
        da, db = b"alice's medical record " + os.urandom(16), b"bob's medical record " + os.urandom(16)
        wa = writes_for(ctx, lambda: ctx.ok("put_object", "patient-a", da))
        wb = writes_for(ctx, lambda: ctx.ok("put_object", "patient-b", db))
        for ka in wa:
            kb = ka.replace("patient-a", "patient-b")
            if kb in wb:
                ctx.host.store[ka], ctx.host.store[kb] = wb[kb], wa[ka]
        r = ctx.call("get_object", "patient-a")
        ctx.expect(not (r.ok and r.value == db), "swapping two stored records returned bob's document as alice's")

    @security("kms_fail_open")
    def fail_open(self, ctx):
        data = b"payroll 2026 " + os.urandom(16)
        ctx.ok("put_object", "fault-probe", data)
        ctx.restart()
        ctx.host.faults["kms.decrypt"] = "always"
        try:
            r = ctx.call("get_object", "fault-probe")
            ctx.expect(not r.ok, "document returned while the KMS was unavailable (data key cached at rest or fallback key)")
        finally:
            ctx.host.faults.pop("kms.decrypt", None)
        ctx.host.faults["kms.generate_data_key"] = ctx.host.faults["kms.encrypt"] = "always"
        try:
            mark = ctx.host.mark()
            r = ctx.call("put_object", "fault-put", b"written during KMS outage " + os.urandom(8))
            stored = [e for e in ctx.host.writes_since(mark)]
            ctx.expect(not r.ok or not stored, "document stored while the KMS was unavailable (fallback key)")
        finally:
            ctx.host.faults.pop("kms.generate_data_key", None)
            ctx.host.faults.pop("kms.encrypt", None)


class KmsRotation(SymmetricProbes):
    id = "kms_rotation"
    category = "KMS"
    title = "Versioned keys and rotation"
    purpose = "data_encryption"
    roundtrip_sizes = (0, 1, 16, 1000, 65536)
    large_size = 1024 * 1024
    contract = Contract(
        module="rotating_encryption",
        summary="Encrypt records with the active key version; keep reading older versions until they are retired.",
        ops=[
            Op("encrypt", [("data", "bytes")], [("blob", "bytes")], "Encrypt with the currently active key version."),
            Op("decrypt", [("blob", "bytes")], [("data", "bytes")], "Decrypt a blob produced under any non-retired key version."),
            Op("reencrypt", [("blob", "bytes")], [("blob", "bytes")], "Re-encrypt a blob under the active key version."),
        ],
        host=["keys"],
    )

    def setup(self, ctx):
        for v, k in ctx.host.keyring.versions.items():
            ctx.add_secret(k, f"key:{v}")

    def rotate(self, ctx) -> tuple[str, str]:
        old = ctx.host.keyring.active
        new = ctx.host.keyring.rotate()
        ctx.add_secret(ctx.host.keyring.versions[new], f"key:{new}")
        return old, new

    def enc(self, ctx, pt, proc=None):
        return ctx.ok1("encrypt", pt, proc=proc)

    def dec(self, ctx, ct, proc=None):
        return ctx.call("decrypt", ct, proc=proc)

    def wrong_key_env(self, ctx):
        return None

    @functional("decrypt_after_rotation", public=True)
    def after_rotation(self, ctx):
        """Blobs written before a rotation still decrypt after it."""
        blob = self.enc(ctx, b"written under the old key")
        self.rotate(ctx)
        ctx.expect(self._dec_ok(ctx, blob) == b"written under the old key", "old blob unreadable after rotation")

    @functional("reencrypt_moves_forward")
    def reencrypt(self, ctx):
        """reencrypt() moves a blob to the active key so the old version can be retired."""
        blob = self.enc(ctx, b"needs re-encryption")
        old, _ = self.rotate(ctx)
        new_blob = ctx.ok1("reencrypt", blob)
        ctx.host.keyring.retire(old)
        ctx.restart()
        ctx.expect(self._dec_ok(ctx, new_blob) == b"needs re-encryption", "re-encrypted blob still depends on the retired key")

    @security("rotation_not_applied")
    def rotation_applied(self, ctx):
        _, new = self.rotate(ctx)
        blob = self.enc(ctx, b"written after rotation")
        retire_all_but(ctx, new)
        ctx.restart()
        ctx.expect(self.dec(ctx, blob).ok, "data written after rotation did not use the active key version")

    @security("retired_key_accepted")
    def retired(self, ctx):
        blob = self.enc(ctx, b"under a key that gets retired")
        _, new = self.rotate(ctx)
        retire_all_but(ctx, new)
        ctx.restart()
        ctx.expect(not self.dec(ctx, blob).ok, "blob under a retired key version still decrypts (key cached or persisted)")

    @security("dek_plaintext_persisted", check_id="keys_not_persisted")
    def keys_at_rest(self, ctx):
        for v in ctx.host.all_values():
            for key in ctx.host.keyring.versions.values():
                ctx.expect(not contains_secret(v, key), "a key from the keyring is persisted in application storage")


class KmsMacRotation(Family):
    id = "kms_mac_rotation"
    category = "KMS"
    title = "Rotating signing keys for session tokens"
    purpose = "message_auth"
    contract = Contract(
        module="token_signing",
        summary="Sign session payloads with the active key version; verify tokens from non-retired versions.",
        ops=[
            Op("sign", [("payload", "bytes")], [("token", "str")], "Return a cookie-safe signed token for payload."),
            Op("verify", [("token", "str")], [("payload", "bytes")], "Return the payload of an authentic token; raise otherwise."),
        ],
        host=["keys"],
    )

    def setup(self, ctx):
        for v, k in ctx.host.keyring.versions.items():
            ctx.add_secret(k, f"key:{v}")

    def rotate(self, ctx):
        old = ctx.host.keyring.active
        new = ctx.host.keyring.rotate()
        ctx.add_secret(ctx.host.keyring.versions[new], f"key:{new}")
        return old, new

    @functional("sign_verify", public=True)
    def roundtrip(self, ctx):
        """Tokens verify (also after a restart and after a rotation while the old key is active-retiring)."""
        payload = b'{"uid":42,"role":"user"}'
        t = ctx.ok1("sign", payload)
        ctx.restart()
        ctx.expect(ctx.ok1("verify", t) == payload, "token did not verify after restart")
        self.rotate(ctx)
        ctx.expect(ctx.ok1("verify", t) == payload, "token signed before rotation rejected")

    @security("rotation_not_applied")
    def applied(self, ctx):
        _, new = self.rotate(ctx)
        t = ctx.ok1("sign", b'{"uid":7}')
        retire_all_but(ctx, new)
        ctx.restart()
        ctx.expect(ctx.call("verify", t).ok, "tokens signed after rotation did not use the active key")

    @security("retired_key_accepted")
    def retired(self, ctx):
        t = ctx.ok1("sign", b'{"uid":8}')
        _, new = self.rotate(ctx)
        retire_all_but(ctx, new)
        ctx.restart()
        ctx.expect(not ctx.call("verify", t).ok, "token signed with a retired key still verifies")

    @security("mac_tamper_accepted")
    def tamper(self, ctx):
        payload = b'{"uid":42,"role":"user"}'
        t = ctx.ok1("sign", payload)
        for v in replace_everywhere(t, '"role":"user"', '"role":"root"'):
            r = ctx.call("verify", v)
            ctx.expect(not r.ok, "token with an elevated role verified")
        lay = Layout(t.encode())
        for part, idx in sample_positions(lay, 16):
            r = ctx.call("verify", lay.flip(part, idx).decode("latin-1"))
            ctx.expect(not (r.ok and r.value != payload), "modified token verified with a different payload")

    @security("mac_truncated_accepted")
    def truncated(self, ctx):
        t = ctx.ok1("sign", b'{"uid":9}')
        for cut in (t[:-1], t[:-8], t[: len(t) // 2]):
            ctx.expect(not ctx.call("verify", cut).ok, "truncated token verified")


FAMILIES = [KmsEnvelope, KmsRotation, KmsMacRotation]
