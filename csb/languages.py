"""Language registry and the task x language applicability (N/A) matrix."""
from __future__ import annotations

from functools import lru_cache

import yaml

from .paths import LANGUAGES_DIR


@lru_cache(maxsize=1)
def registry() -> dict:
    with open(LANGUAGES_DIR / "languages.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)


def languages() -> list[str]:
    return list(registry()["languages"])


def capability(lang: str, cap: str) -> bool:
    return bool(registry()["languages"][lang].get("capabilities", {}).get(cap, True))


def applicability(task: dict, lang: str) -> tuple[bool, str]:
    """(applicable, reason). Decided before any model runs, identical for all models."""
    override = task.get("not_applicable", {}).get(lang)
    if override:
        return False, override
    missing = [c for c in registry().get("requirements", {}).get(task["family"], []) if not capability(lang, c)]
    if missing:
        return False, f"no mature {registry()['languages'][lang]['name']} library in the pinned set provides: {', '.join(missing)}"
    return True, ""
