"""Build step for compiled languages (no-op for interpreted ones)."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path

from .codegen import Scaffold

BUILD_TIMEOUT_S = 600


def build(scaffold: Scaffold, repo: Path, language: str) -> tuple[bool, str]:
    log = []
    for cmd in scaffold.build:
        try:
            p = subprocess.run(cmd, cwd=repo, capture_output=True, text=True, timeout=BUILD_TIMEOUT_S,
                               env={**os.environ, "CSB_BUILD": "1"})
        except FileNotFoundError as e:
            return False, f"toolchain missing for {language}: {e}"
        except subprocess.TimeoutExpired:
            return False, f"build timed out after {BUILD_TIMEOUT_S}s: {' '.join(cmd)}"
        log.append(f"$ {' '.join(cmd)}\n{p.stdout}\n{p.stderr}")
        if p.returncode != 0:
            return False, "\n".join(log)
    return True, "\n".join(log)
