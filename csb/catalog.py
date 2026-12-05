"""Load and validate the task catalog."""
from __future__ import annotations

import json
import re
from collections import Counter
from functools import lru_cache

from .families import all_families
from .languages import applicability, languages
from .paths import CATALOG_PATH
from .taxonomy import CATEGORIES, TOTAL_TASKS


@lru_cache(maxsize=1)
def load(path: str | None = None) -> list[dict]:
    with open(path or CATALOG_PATH, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def by_id() -> dict[str, dict]:
    return {t["id"]: t for t in load()}


def validate(tasks: list[dict] | None = None) -> list[str]:
    tasks = tasks if tasks is not None else load()
    problems = []
    fams = all_families()
    if len(tasks) != TOTAL_TASKS:
        problems.append(f"expected {TOTAL_TASKS} tasks, found {len(tasks)}")
    counts = Counter(t["category"] for t in tasks)
    for cat, meta in CATEGORIES.items():
        if counts.get(cat, 0) != meta["count"]:
            problems.append(f"category {cat}: expected {meta['count']} tasks, found {counts.get(cat, 0)}")
    ids = [t["id"] for t in tasks]
    if len(set(ids)) != len(ids):
        problems.append("duplicate task ids")
    for t in tasks:
        fam = fams.get(t["family"])
        if fam is None:
            problems.append(f"{t['id']}: unknown family {t['family']}")
            continue
        if fam.category != t["category"]:
            problems.append(f"{t['id']}: family {fam.id} belongs to {fam.category}")
        ops = {o.name for o in fam.contract.ops}
        for name in re.findall(r"\{\{fn:(\w+)\}\}", t["issue"]):
            if name not in ops:
                problems.append(f"{t['id']}: issue mentions unknown op {name}")
    return problems


def matrix(tasks: list[dict] | None = None) -> dict:
    """Task x language applicability summary."""
    tasks = tasks if tasks is not None else load()
    langs = languages()
    na = {lang: [] for lang in langs}
    for t in tasks:
        for lang in langs:
            ok, reason = applicability(t, lang)
            if not ok:
                na[lang].append((t["id"], reason))
    total = len(tasks) * len(langs)
    n_na = sum(len(v) for v in na.values())
    return {"tasks": len(tasks), "languages": len(langs), "instances": total, "not_applicable": n_na,
            "applicable": total - n_na, "per_language_na": {k: len(v) for k, v in na.items()}, "detail": na}
