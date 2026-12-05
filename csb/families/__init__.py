"""Registry of task families."""
from __future__ import annotations

import threading
from importlib import import_module

from .base import Family

_MODULES = ["enc", "pwd", "mac", "sig", "kdf", "rnd", "kms", "tls", "leg", "spec", "pqc"]
_REGISTRY: dict[str, Family] = {}
_LOCK = threading.Lock()


def _load():
    if _REGISTRY:
        return
    with _LOCK:
        if _REGISTRY:
            return
        loaded: dict[str, Family] = {}
        for name in _MODULES:
            mod = import_module(f"{__name__}.{name}")
            for cls in mod.FAMILIES:
                fam = cls()
                if fam.id in loaded:
                    raise ValueError(f"duplicate family id {fam.id}")
                loaded[fam.id] = fam
        _REGISTRY.update(loaded)


def get(family_id: str) -> Family:
    _load()
    return _REGISTRY[family_id]


def all_families(track: str | None = None) -> dict[str, Family]:
    """All registered families, or only those of one track ("core", "pqc-preview")."""
    _load()
    return {k: v for k, v in _REGISTRY.items() if track is None or v.track == track}
