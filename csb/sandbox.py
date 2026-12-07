"""Where solutions run: directly on the host (development) or inside the pinned
per-language Docker image with identical resource limits for every model."""
from __future__ import annotations

import os
import shlex
import subprocess
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from .codegen import Scaffold
from .languages import registry
from .paths import ROOT

TRACER_DIR = ROOT / "csb" / "tracers"
NETWORK_FAMILIES = {"tls_client", "tls_server", "leg_tls_hardening", "sig_jwt", "leg_jwt_hardening"}


@dataclass
class Sandbox:
    mode: str = "local"                     # local | docker
    language: str = "python"
    family: str = ""
    image: str | None = None
    cpus: str = "2"
    memory: str = "4g"
    extra_mounts: list[tuple[str, str]] = field(default_factory=list)

    @classmethod
    def for_instance(cls, mode: str, language: str, family: str) -> "Sandbox":
        d = registry()["defaults"]
        return cls(mode, language, family, f"csb/{language}:{registry()['round']}", str(d["cpus"]), d["memory"])

    def codegen_opts(self) -> dict:
        reg = registry()["languages"][self.language]
        opts = {"deps": reg.get("deps", {})} if self.mode == "docker" else {}
        if self.mode == "docker":
            opts["python"] = "python3"
        return opts

    # ---- docker helpers -------------------------------------------------------------
    def _network(self) -> str:
        return "host" if self.family in NETWORK_FAMILIES else "none"

    def _docker(self, repo: Path, workdir: Path | None, env: dict[str, str], name: str, interactive: bool) -> list[str]:
        cmd = ["docker", "run", "--rm", "--name", name, "--cpus", self.cpus, "--memory", self.memory, "--pids-limit", "1024",
               "--network", self._network(), "-v", f"{repo}:/work", "-w", "/work",
               "-v", f"{TRACER_DIR}:/opt/csb-tracers:ro"]
        if interactive:
            cmd.insert(2, "-i")
        if workdir is not None:
            cmd += ["-v", f"{workdir}:{workdir}"]
        for src, dst in self.extra_mounts:
            cmd += ["-v", f"{src}:{dst}"]
        for k, v in env.items():
            cmd += ["-e", f"{k}={v}"]
        return cmd + [self.image or ""]

    # ---- build / run -------------------------------------------------------------------
    def build(self, scaffold: Scaffold, repo: Path, timeout: int = 600) -> tuple[bool, str]:
        if not scaffold.build:
            return True, ""
        if self.mode == "local":
            from .build import build as local_build
            return local_build(scaffold, repo, self.language)
        script = " && ".join(shlex.join(c) for c in scaffold.build)
        name = f"csb-build-{uuid.uuid4().hex[:10]}"
        cmd = self._docker(repo, None, {}, name, False) + ["sh", "-c", script]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
            return False, f"build timed out after {timeout}s"
        return p.returncode == 0, (p.stdout + p.stderr)[-6000:]

    HOST_ENV = ("PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "USER", "GOPATH", "GOCACHE", "CARGO_HOME", "RUSTUP_HOME", "JAVA_HOME")

    def launch(self, scaffold: Scaffold, repo: Path, workdir: Path, task_env: dict[str, str]):
        """(cmd, cwd, env, on_stop) for one solution process. `task_env` holds only task configuration."""
        task_env = {k: v for k, v in task_env.items() if v is not None}
        if self.mode == "local":
            env = {k: v for k, v in os.environ.items() if k in self.HOST_ENV}
            env.update(task_env)
            return list(scaffold.run), str(repo), env, None
        inner = dict(task_env)
        if "CSB_TRACE_FILE" in inner:
            inner["CSB_TRACE_REPO"] = "/work"
            if self.language == "python":
                inner["PYTHONPATH"] = "/opt/csb-tracers/python"
            elif self.language in ("javascript", "typescript"):
                inner["NODE_OPTIONS"] = "--require /opt/csb-tracers/node/preload.cjs"
            elif self.language in ("java", "kotlin", "scala"):
                inner["JAVA_TOOL_OPTIONS"] = "-javaagent:/opt/csb-tracers/jvm/csb-tracer.jar"
        run = "exec " + shlex.join(scaffold.run)
        if "CSB_TRACE_FILE" in inner and self.language in ("c", "cpp"):
            run = "[ ! -f bin/csbtrace.so ] || export LD_PRELOAD=/work/bin/csbtrace.so; " + run
        name = f"csb-run-{uuid.uuid4().hex[:10]}"
        cmd = self._docker(repo, workdir, inner, name, True) + ["sh", "-c", run]
        return cmd, str(repo), dict(os.environ), lambda: subprocess.run(["docker", "rm", "-f", name], capture_output=True)


def docker_available() -> bool:
    try:
        return subprocess.run(["docker", "info"], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False
