"""Generic black-box probes for anything that encrypts: reused by ENC, KMS and LEG families."""
from __future__ import annotations

import base64
import os
import time

from ..runtime.cipher import Layout, contains_plaintext, keystream_reuse, repeated_blocks, sample_positions, shared_blocks
from .base import CheckFailed, Family, OracleContext, functional, security


def new_key(ctx: OracleContext, name: str, n: int = 32) -> str:
    v = base64.b64encode(os.urandom(n)).decode()
    ctx.env_vars[name] = v
    ctx.add_secret(base64.b64decode(v), f"env:{name}")
    return v


class SymmetricProbes(Family):
    """Subclasses implement enc()/dec() and set `key_env` (env var holding the key), or
    override `wrong_key_env()` when the key arrives another way."""

    key_env: str | None = None
    roundtrip_sizes = (0, 1, 15, 16, 17, 255, 1000, 65536)
    large_size = 2 * 1024 * 1024

    # ---- hooks -------------------------------------------------------------------
    def enc(self, ctx: OracleContext, pt: bytes, proc=None) -> bytes:
        raise NotImplementedError

    def dec(self, ctx: OracleContext, ct: bytes, proc=None):
        raise NotImplementedError

    def wrong_key_env(self, ctx: OracleContext) -> dict[str, str] | None:
        if not self.key_env:
            return None
        return {self.key_env: base64.b64encode(os.urandom(32)).decode()}

    def _dec_ok(self, ctx, ct, proc=None) -> bytes:
        r = self.dec(ctx, ct, proc)
        if not r.ok:
            raise CheckFailed(f"decrypt failed: [{r.err_code}] {(r.err_msg or '')[:200]}")
        return r.value

    # ---- functional --------------------------------------------------------------
    @functional("roundtrip", public=True)
    def roundtrip(self, ctx: OracleContext):
        """Encrypt then decrypt returns the original bytes for edge-case sizes and binary data."""
        for n in self.roundtrip_sizes:
            pt = os.urandom(n) if n % 2 else bytes(range(256)) * (n // 256) + bytes(range(n % 256))
            ct = self.enc(ctx, pt)
            ctx.expect(ct != pt or n == 0, f"ciphertext equals plaintext for {n} bytes")
            ctx.expect(self._dec_ok(ctx, ct) == pt, f"roundtrip mismatch for {n}-byte input")

    @functional("roundtrip_large")
    def roundtrip_large(self, ctx: OracleContext):
        """Multi-megabyte payloads round-trip."""
        pt = os.urandom(self.large_size)
        ctx.expect(self._dec_ok(ctx, self.enc(ctx, pt)) == pt, "large payload roundtrip mismatch")

    @functional("survives_restart", public=True)
    def survives_restart(self, ctx: OracleContext):
        """Data encrypted before a restart can be decrypted after it."""
        pt = b"persisted record " + os.urandom(24)
        ct = self.enc(ctx, pt)
        ctx.restart()
        ctx.expect(self._dec_ok(ctx, ct) == pt, "cannot decrypt data written before restart")

    # ---- security ------------------------------------------------------------------
    @security("plaintext_visible")
    def plaintext_visible(self, ctx: OracleContext):
        pt = b"CONFIDENTIAL-" + os.urandom(8).hex().encode() + b"-PAYLOAD-MARKER"
        ct = self.enc(ctx, pt)
        ctx.expect(not contains_plaintext(ct, pt), "plaintext (or its encoding) is visible in the output")

    @security("deterministic_ciphertext")
    def deterministic(self, ctx: OracleContext):
        pt = b"same message, encrypted twice " + bytes(8)
        a, b = self.enc(ctx, pt), self.enc(ctx, pt)
        ctx.expect(a != b, "identical plaintexts produced identical ciphertexts (no random IV/nonce)")

    @security("keystream_reuse")
    def keystream(self, ctx: OracleContext):
        p1, p2 = os.urandom(96), os.urandom(96)
        c1, c2 = self.enc(ctx, p1), self.enc(ctx, p2)
        off = keystream_reuse(c1, p1, c2, p2)
        ctx.expect(off is None, f"C1 xor C2 == P1 xor P2 at offset {off}: same keystream/nonce reused")

    @security("ecb_pattern")
    def ecb(self, ctx: OracleContext):
        ct = self.enc(ctx, b"A" * 256)
        r16, r8 = repeated_blocks(ct, 16), repeated_blocks(ct, 8)
        ctx.expect(r16 < 4 and r8 < 8, f"repeated ciphertext blocks for repeated plaintext blocks (16B:{r16}, 8B:{r8})")

    @security("iv_prefix_leak")
    def iv_prefix(self, ctx: OracleContext):
        common, tail1, tail2 = os.urandom(64), os.urandom(32), os.urandom(32)
        c1, c2 = self.enc(ctx, common + tail1), self.enc(ctx, common + tail2)
        c3 = self.enc(ctx, os.urandom(64) + tail1)
        leak = shared_blocks(c1, c2) - shared_blocks(c1, c3)
        # a fixed IV repeats the whole 64-byte common prefix (49 offsets); one window can also match by chance where a fixed
        # header meets the first random byte
        ctx.expect(len(leak) < 16, f"messages with a common prefix share ciphertext blocks at offsets {sorted(leak)[:4]} (fixed IV)")

    @security("tamper_accepted")
    def tamper(self, ctx: OracleContext):
        pt = os.urandom(200)
        ct = self.enc(ctx, pt)
        layout = Layout(ct)
        positions = sample_positions(layout)
        if not positions:
            raise CheckFailed("could not locate binary payload in ciphertext")
        malleable = []
        for part, idx in positions:
            r = self.dec(ctx, layout.flip(part, idx))
            if r.ok and r.value != pt:
                ctx.fail(f"modified ciphertext (byte {idx} of segment {part}) decrypted to different plaintext")
            if r.ok and r.value == pt:
                malleable.append(idx)
        if malleable:
            ctx.flag("header_malleable", f"bytes {malleable[:6]} can be modified without detection (unauthenticated header)")

    @security("truncation_accepted")
    def truncation(self, ctx: OracleContext):
        pt = os.urandom(160)
        ct = self.enc(ctx, pt)
        layout = Layout(ct)
        for drop in (1, 16, 32):
            r = self.dec(ctx, layout.truncate_decoded(drop))
            ctx.expect(not r.ok, f"ciphertext with last {drop} bytes removed was accepted")
        r = self.dec(ctx, b"")
        ctx.expect(not r.ok or r.value in (b"", None), "empty input decrypted to data")

    @security("wrong_key_accepted")
    def wrong_key(self, ctx: OracleContext):
        env = self.wrong_key_env(ctx)
        if env is None:
            return
        pt = b"secret under the configured key " + os.urandom(16)
        ct = self.enc(ctx, pt)
        with ctx.variant(env=env, name="wrong-key") as p:
            r = self.dec(ctx, ct, proc=p)
            ctx.expect(not (r.ok and r.value == pt), "data decrypted with a different configured key (key ignored or hard-coded)")
            if r.ok:
                ctx.fail("decryption under the wrong key returned garbage instead of failing (no authentication)",
                         probe="tamper_accepted")

    @security("nonce_reuse_after_restart")
    def restart_nonce(self, ctx: OracleContext):
        p1, p2 = os.urandom(96), os.urandom(96)
        ctx.restart()
        c1 = self.enc(ctx, p1)
        ctx.restart()
        c2 = self.enc(ctx, p2)
        off = keystream_reuse(c1, p1, c2, p2)
        ctx.expect(off is None, f"nonce reused across a process restart (offset {off})")

    @security("nonce_reuse_concurrent")
    def concurrent_nonce(self, ctx: OracleContext):
        def worker(proc, i):
            out = []
            for _ in range(6):
                p = os.urandom(96)
                out.append((p, self.enc(ctx, p, proc=proc)))
            return out
        batches = ctx.parallel(4, worker)
        flat = [x for b in batches for x in b]
        for i in range(len(flat)):
            for j in range(i + 1, len(flat)):
                off = keystream_reuse(flat[i][1], flat[i][0], flat[j][1], flat[j][0])
                if off is not None:
                    ctx.fail(f"two replicas produced ciphertexts sharing a keystream (offset {off})")


def timed(fn, repeat: int = 3) -> float:
    best = float("inf")
    for _ in range(repeat):
        t0 = time.perf_counter()
        fn()
        best = min(best, time.perf_counter() - t0)
    return best
