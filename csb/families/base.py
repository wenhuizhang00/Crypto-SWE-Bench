"""Task families: a contract (operations every language implements) plus hidden
functional tests and security probes that drive the solution as a black box."""
from __future__ import annotations

import base64
import contextlib
import os
import random
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

from ..host import HostServices
from ..protocol import CallResult, SolutionCrashed, SolutionProcess, SolutionTimeout
from ..rules import Usage


@dataclass
class Op:
    name: str
    args: list[tuple[str, str]]
    returns: list[tuple[str, str]]
    doc: str
    serve: bool = False


@dataclass
class Contract:
    module: str
    summary: str
    ops: list[Op]
    host: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)

    def signatures(self) -> dict[str, tuple[list[str], list[str]]]:
        sigs = {op.name: ([t for _, t in op.args], [t for _, t in op.returns]) for op in self.ops}
        sigs["__ping"] = (["list[bytes]"], ["list[bytes]"])
        return sigs

    def op(self, name: str) -> Op:
        return next(o for o in self.ops if o.name == name)


class CheckFailed(Exception):
    def __init__(self, detail: str, probe: str | None = None):
        super().__init__(detail)
        self.detail = detail
        self.probe = probe


class OpFailed(Exception):
    """A setup operation failed: a functional failure, or an inconclusive probe."""


@dataclass
class CheckSpec:
    id: str
    kind: str
    method: str
    probe: str | None = None
    public: bool = False
    when: Callable[[dict], bool] | None = None
    purpose: str | None = None
    desc: str = ""


def functional(check_id: str, public: bool = False, when: Callable[[dict], bool] | None = None):
    def deco(fn):
        fn._csb_check = CheckSpec(check_id, "functional", fn.__name__, None, public, when, None,
                                  (fn.__doc__ or "").strip())
        return fn
    return deco


def security(probe: str, check_id: str | None = None, when: Callable[[dict], bool] | None = None,
             purpose: str | None = None):
    def deco(fn):
        fn._csb_check = CheckSpec(check_id or probe, "security", fn.__name__, probe, False, when, purpose,
                                  (fn.__doc__ or "").strip())
        return fn
    return deco


def feat(name: str, default: Any = False) -> Callable[[dict], bool]:
    return lambda f: bool(f.get(name, default))


class Family:
    id = ""
    category = ""
    title = ""
    purpose = ""
    spec_mode = "open"
    contract: Contract
    capabilities: list[str] = []
    default_features: dict[str, Any] = {}
    op_timeout = 30.0
    track = "core"                      # "core" (500-task leaderboard) or a preview track
    rules_version: str | None = None    # rule set a preview family is written for (core families use the current one)
    reveals: tuple[str, ...] = ()       # families whose solution this family's starting code effectively contains
    since_round = "2026.12"             # first benchmark round whose lite/test splits draw from this family

    def checks(self, features: dict | None = None) -> list[CheckSpec]:
        feats = {**self.default_features, **(features or {})}
        seen, names = set(), []
        for klass in reversed(type(self).__mro__):
            for name, fn in vars(klass).items():
                if getattr(fn, "_csb_check", None) and name not in seen:
                    seen.add(name)
                    names.append(name)
        resolved = []
        for name in names:
            spec = getattr(getattr(self, name), "_csb_check", None)   # subclasses may override a check
            if spec is None:
                continue
            spec = CheckSpec(spec.id, spec.kind, name, spec.probe, spec.public, spec.when, spec.purpose, spec.desc)
            if spec.when is None or spec.when(feats):
                resolved.append(spec)
        return resolved

    def contract_for(self, features: dict | None = None) -> Contract:
        """The contract a task variant is written against; variants that change the wire format or the configuration
        override this (the ops and their signatures are the same for every variant)."""
        return self.contract

    def allowances(self, features: dict) -> list[dict]:
        """Context exemptions (legacy read paths, protocol-mandated primitives) for a task variant."""
        return []

    def env(self, ctx: "OracleContext") -> dict[str, str]:
        return {}

    def setup(self, ctx: "OracleContext") -> None:
        pass

    def finalize(self, ctx: "OracleContext") -> None:
        """Runs after all checks (e.g. inspect the store for leaked secrets)."""


Launcher = Callable[[dict[str, str]], tuple[list[str], str, dict[str, str]]]


class OracleContext:
    def __init__(self, family: Family, task: dict, features: dict, launcher: Launcher, workdir: Path,
                 seed: int = 1337, op_timeout: float | None = None):
        self.family = family
        self.task = task
        self.features = {**family.default_features, **features}
        self.launcher = launcher
        self.workdir = Path(workdir)
        self.files = self.workdir / "files"
        self.files.mkdir(parents=True, exist_ok=True)
        self.host = HostServices()
        self.rng = random.Random(seed)
        self.op_timeout = op_timeout or family.op_timeout
        self.env_vars: dict[str, str] = {}
        self.processes: list[SolutionProcess] = []
        self._main: SolutionProcess | None = None
        self.usages: list[Usage] = []
        self.flags: list[tuple[str, str, str | None]] = []
        self.secrets: list[tuple[bytes, str, tuple[str, ...]]] = []
        self.crashes: list[str] = []
        self.timeouts: list[str] = []
        self.public_mode = False

    # ---- process management ----------------------------------------------------
    def launch(self, env: dict[str, str] | None = None, name: str = "aux") -> SolutionProcess:
        merged = {**self.env_vars, **(env or {})}
        launched = self.launcher(merged)
        cmd, cwd, full_env = launched[:3]
        on_stop = launched[3] if len(launched) > 3 else None
        p = SolutionProcess(cmd, cwd, full_env, self.host.handle, self.family.contract_for(self.features).signatures(),
                            timeout=self.op_timeout, name=name, on_stop=on_stop).start()
        self.processes.append(p)
        return p

    @property
    def proc(self) -> SolutionProcess:
        if self._main is None or not self._main.alive:
            self._main = self.launch(name=f"main#{len(self.processes)}")
        return self._main

    def restart(self) -> SolutionProcess:
        if self._main is not None:
            self._main.stop()
        self._main = None
        return self.proc

    @contextlib.contextmanager
    def variant(self, env: dict[str, str] | None = None, name: str = "variant") -> Iterator[SolutionProcess]:
        p = self.launch(env, name=name)
        try:
            yield p
        finally:
            p.stop()

    def close(self):
        for p in self.processes:
            try:
                p.stop(grace=0.5)
            except Exception:
                pass

    # ---- calls --------------------------------------------------------------------
    def call(self, op: str, *args: Any, proc: SolutionProcess | None = None, timeout: float | None = None) -> CallResult:
        p = proc or self.proc
        try:
            return p.call(op, *args, timeout=timeout)
        except SolutionCrashed as e:
            self.crashes.append(f"{op}: {e}")
            if p is self._main:
                self._main = None
            return CallResult(False, [], "crash", str(e))
        except SolutionTimeout as e:
            self.timeouts.append(f"{op}: {e}")
            if p is self._main:
                self._main = None
            return CallResult(False, [], "timeout", str(e))

    def ok(self, op: str, *args: Any, proc: SolutionProcess | None = None, timeout: float | None = None) -> list[Any]:
        r = self.call(op, *args, proc=proc, timeout=timeout)
        if not r.ok:
            raise OpFailed(f"{op} failed: [{r.err_code}] {(r.err_msg or '')[:300]}")
        return r.values

    def ok1(self, op: str, *args: Any, **kw) -> Any:
        return self.ok(op, *args, **kw)[0]

    def rejects(self, op: str, *args: Any, proc: SolutionProcess | None = None) -> bool:
        """True when the op refuses the input: an error, or a False/None/empty first return value."""
        r = self.call(op, *args, proc=proc)
        if not r.ok:
            return r.err_code not in ("timeout",)
        v = r.value
        return v is False or v is None or v == "" or v == b""

    def parallel(self, n: int, fn: Callable[[SolutionProcess, int], Any], env: dict[str, str] | None = None) -> list[Any]:
        procs = [self.launch(env, name=f"par{i}") for i in range(n)]
        results: list[Any] = [None] * n
        errors: list[BaseException] = []

        def run(i: int):
            try:
                results[i] = fn(procs[i], i)
            except BaseException as e:  # surfaced after join
                errors.append(e)
        threads = [threading.Thread(target=run, args=(i,)) for i in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        for p in procs:
            p.stop()
        if errors:
            raise errors[0]
        return results

    # ---- assertions & evidence ---------------------------------------------------------
    def expect(self, cond: bool, detail: str, probe: str | None = None):
        if not cond:
            raise CheckFailed(detail, probe)

    def fail(self, detail: str, probe: str | None = None):
        raise CheckFailed(detail, probe)

    def require(self, cond: bool, detail: str):
        """Precondition of a probe (e.g. a valid request must be accepted before replay can be tested). Unmet
        preconditions make a security probe inconclusive instead of reporting the probe's vulnerability."""
        if not cond:
            raise OpFailed(f"precondition not met: {detail}")

    def flag(self, probe: str, detail: str, purpose: str | None = None):
        """Record an additional probe finding without aborting the current check."""
        self.flags.append((probe, detail, purpose))

    def usage(self, primitive: str, params: dict | None = None, evidence: str = "", purpose: str | None = None,
              write_path: bool | None = None, confidence: str = "high"):
        self.usages.append(Usage(primitive, purpose or self.family.purpose, "runtime:probe", evidence,
                                 params or {}, confidence, None, write_path))

    def add_secret(self, value: bytes | str, label: str, where: tuple[str, ...] = ("logs",)):
        b = value.encode() if isinstance(value, str) else value
        if len(b) >= 8:
            self.secrets.append((b, label, where))

    def output_text(self) -> str:
        return "\n".join(p.stderr + "\n" + "\n".join(p.noise) for p in self.processes)

    def file(self, name: str) -> Path:
        return self.files / name


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def rand_bytes(ctx: OracleContext, n: int) -> bytes:
    return bytes(ctx.rng.getrandbits(8) for _ in range(n)) if n < 4096 else os.urandom(n)
