"""Language-neutral line protocol between the harness and a solution process.

harness -> solution
    R <op> <tok>*                  request
    H ok <tok>*  |  H err <code> <b64msg>      reply to a host call
solution -> harness
    @csb ok <tok>*  |  @csb err <code> <b64msg>  response
    @csb host <service.method> <tok>*           host call (store / kms / keys)
Any other stdout line is treated as noise (kept for secret-leak scanning).

Tokens: bytes/str -> base64 ("-" for empty), int -> decimal, bool -> 1/0,
null -> "~". A trailing list[...] type consumes all remaining tokens.
"""
from __future__ import annotations

import base64
import os
import queue
import subprocess
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable

NULL = "~"
EMPTY = "-"


class ProtocolError(Exception):
    pass


class SolutionCrashed(Exception):
    pass


class SolutionTimeout(Exception):
    pass


def enc(value: Any, typ: str) -> list[str]:
    if typ.startswith("list["):
        inner = typ[5:-1]
        out: list[str] = []
        for v in value or []:
            out.extend(enc(v, inner))
        return out
    if typ.endswith("?"):
        if value is None:
            return [NULL]
        typ = typ[:-1]
    if typ == "bytes":
        b = bytes(value)
        return [base64.b64encode(b).decode() if b else EMPTY]
    if typ == "str":
        b = str(value).encode("utf-8")
        return [base64.b64encode(b).decode() if b else EMPTY]
    if typ == "int":
        return [str(int(value))]
    if typ == "bool":
        return ["1" if value else "0"]
    raise ProtocolError(f"unknown type {typ}")


def dec(tok: str, typ: str) -> Any:
    if typ.endswith("?"):
        if tok == NULL:
            return None
        typ = typ[:-1]
    if typ in ("bytes", "str"):
        raw = b"" if tok == EMPTY else base64.b64decode(tok, validate=True)
        return raw if typ == "bytes" else raw.decode("utf-8")
    if typ == "int":
        return int(tok)
    if typ == "bool":
        if tok not in ("0", "1"):
            raise ProtocolError(f"bad bool token {tok!r}")
        return tok == "1"
    raise ProtocolError(f"unknown type {typ}")


def dec_many(toks: list[str], types: list[str]) -> list[Any]:
    out: list[Any] = []
    i = 0
    for t in types:
        if t.startswith("list["):
            out.append([dec(x, t[5:-1]) for x in toks[i:]])
            i = len(toks)
        else:
            if i >= len(toks):
                raise ProtocolError(f"missing return value of type {t}")
            out.append(dec(toks[i], t))
            i += 1
    if i != len(toks):
        raise ProtocolError(f"unexpected extra tokens: {toks[i:]}")
    return out


@dataclass
class CallResult:
    ok: bool
    values: list[Any] = field(default_factory=list)
    err_code: str | None = None
    err_msg: str | None = None
    elapsed: float = 0.0

    @property
    def value(self) -> Any:
        return self.values[0] if self.values else None


HostHandler = Callable[[str, list[str]], tuple[bool, list[str] | tuple[str, str]]]


class SolutionProcess:
    """A running solution speaking the line protocol."""

    def __init__(self, cmd: list[str], cwd: str, env: dict[str, str], host: HostHandler | None,
                 signatures: dict[str, tuple[list[str], list[str]]], timeout: float = 30.0, name: str = "main",
                 on_stop: Callable[[], None] | None = None):
        self.cmd, self.cwd, self.env, self.host = cmd, cwd, env, host
        self.on_stop = on_stop
        self.signatures = signatures
        self.timeout = timeout
        self.name = name
        self.proc: subprocess.Popen | None = None
        self._lines: "queue.Queue[str | None]" = queue.Queue()
        self.stderr_chunks: list[str] = []
        self.noise: list[str] = []
        self.exit_code: int | None = None
        self._lock = threading.Lock()

    # ---- lifecycle -------------------------------------------------------
    def start(self) -> "SolutionProcess":
        self.proc = subprocess.Popen(
            self.cmd, cwd=self.cwd, env=self.env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, bufsize=0, start_new_session=True)
        threading.Thread(target=self._read_stdout, daemon=True).start()
        threading.Thread(target=self._read_stderr, daemon=True).start()
        return self

    def _read_stdout(self):
        assert self.proc and self.proc.stdout
        buf = b""
        while True:
            chunk = self.proc.stdout.read1(65536) if hasattr(self.proc.stdout, "read1") else self.proc.stdout.read(65536)
            if not chunk:
                break
            buf += chunk
            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                self._lines.put(line.decode("utf-8", "replace").rstrip("\r"))
        if buf:
            self._lines.put(buf.decode("utf-8", "replace"))
        self._lines.put(None)

    def _read_stderr(self):
        assert self.proc and self.proc.stderr
        total = 0
        for raw in iter(lambda: self.proc.stderr.read(65536), b""):
            if total < 4_000_000:
                self.stderr_chunks.append(raw.decode("utf-8", "replace"))
                total += len(raw)

    @property
    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    @property
    def stderr(self) -> str:
        return "".join(self.stderr_chunks)

    def stop(self, grace: float = 1.0):
        if not self.proc:
            return
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.proc.pid, 9)
            except (ProcessLookupError, PermissionError):
                self.proc.kill()
            self.proc.wait(timeout=5)
        self.exit_code = self.proc.returncode
        if self.on_stop:
            try:
                self.on_stop()
            except Exception:
                pass
            self.on_stop = None

    # ---- calls -------------------------------------------------------------
    def _write(self, line: str):
        assert self.proc and self.proc.stdin
        try:
            self.proc.stdin.write((line + "\n").encode())
            self.proc.stdin.flush()
        except (BrokenPipeError, OSError) as e:
            raise SolutionCrashed(f"{self.name}: stdin closed ({e}); stderr tail: {self.stderr[-800:]}")

    def send(self, op: str, *args: Any):
        """Fire a request without waiting (used for long-running `serve` ops)."""
        arg_types, _ = self.signatures[op]
        toks: list[str] = []
        for a, t in zip(args, arg_types):
            toks.extend(enc(a, t))
        self._write(" ".join(["R", op, *toks]))

    def call(self, op: str, *args: Any, timeout: float | None = None) -> CallResult:
        if op not in self.signatures:
            raise ProtocolError(f"unknown op {op}")
        arg_types, ret_types = self.signatures[op]
        if len(args) != len(arg_types):
            raise ProtocolError(f"{op} expects {len(arg_types)} args, got {len(args)}")
        toks: list[str] = []
        for a, t in zip(args, arg_types):
            toks.extend(enc(a, t))
        return self.call_raw(op, toks, ret_types, timeout)

    def call_raw(self, op: str, toks: list[str], ret_types: list[str], timeout: float | None = None) -> CallResult:
        with self._lock:
            if not self.alive:
                raise SolutionCrashed(f"{self.name}: process not running (exit={self.proc.poll() if self.proc else None}); "
                                      f"stderr tail: {self.stderr[-800:]}")
            deadline = time.monotonic() + (timeout or self.timeout)
            t0 = time.monotonic()
            self._write(" ".join(["R", op, *toks]))
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self.stop(grace=0.1)
                    raise SolutionTimeout(f"{self.name}: op {op} timed out after {timeout or self.timeout}s")
                try:
                    line = self._lines.get(timeout=remaining)
                except queue.Empty:
                    continue
                if line is None:
                    time.sleep(0.05)
                    raise SolutionCrashed(f"{self.name}: exited during {op} (code={self.proc.poll()}); "
                                          f"stderr tail: {self.stderr[-1500:]}")
                if not line.startswith("@csb "):
                    if len(self.noise) < 20000:
                        self.noise.append(line)
                    continue
                parts = line[5:].split(" ")
                kind = parts[0]
                if kind == "host":
                    self._handle_host(parts[1] if len(parts) > 1 else "", parts[2:])
                    continue
                elapsed = time.monotonic() - t0
                if kind == "ok":
                    vals = [t for t in parts[1:] if t != ""]
                    try:
                        return CallResult(True, dec_many(vals, ret_types), elapsed=elapsed)
                    except Exception as e:  # malformed return values count as an error result
                        return CallResult(False, [], "protocol", f"bad return values: {e}", elapsed)
                if kind == "err":
                    code = parts[1] if len(parts) > 1 else "fail"
                    msg = ""
                    if len(parts) > 2 and parts[2] not in ("", EMPTY):
                        try:
                            msg = base64.b64decode(parts[2]).decode("utf-8", "replace")
                        except Exception:
                            msg = parts[2]
                    return CallResult(False, [], code, msg, elapsed)
                self.noise.append(line)

    def _handle_host(self, method: str, toks: list[str]):
        if self.host is None:
            self._write("H err nohost " + base64.b64encode(b"no host services").decode())
            return
        try:
            ok, payload = self.host(method, toks)
        except Exception as e:  # host bugs must not hang the solution
            ok, payload = False, ("hosterror", str(e))
        if ok:
            self._write(" ".join(["H", "ok", *payload]))  # type: ignore[arg-type]
        else:
            code, msg = payload  # type: ignore[misc]
            self._write(f"H err {code} " + (base64.b64encode(msg.encode()).decode() if msg else EMPTY))
