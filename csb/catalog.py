"""Load and validate the task catalog."""
from __future__ import annotations

import json
import re
from collections import Counter
from functools import lru_cache

from .families import all_families
from .languages import applicability, languages
from .paths import CATALOG_PATH, PREVIEW_CATALOG_PATH
from .taxonomy import CATEGORIES, PREVIEW_CATEGORIES, TOTAL_TASKS


@lru_cache(maxsize=4)
def load(path: str | None = None) -> list[dict]:
    with open(path or CATALOG_PATH, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def load_track(track: str = "core") -> list[dict]:
    """Tasks of one track: the 500-task core catalog or the PQC preview catalog."""
    if track == "core":
        return load()
    if track == "pqc-preview":
        return load(str(PREVIEW_CATALOG_PATH)) if PREVIEW_CATALOG_PATH.exists() else []
    raise ValueError(f"unknown track {track!r}")


def by_id() -> dict[str, dict]:
    return {t["id"]: t for t in load() + load_track("pqc-preview")}


def track_of(task: dict) -> str:
    return task.get("track", "core")


def validate_preview(tasks: list[dict] | None = None) -> list[str]:
    tasks = tasks if tasks is not None else load_track("pqc-preview")
    fams, problems = all_families(), []
    expected = sum(c["count"] for c in PREVIEW_CATEGORIES.values())
    if len(tasks) != expected:
        problems.append(f"expected {expected} preview tasks, found {len(tasks)}")
    if len({t["id"] for t in tasks}) != len(tasks):
        problems.append("duplicate preview task ids")
    for t in tasks:
        fam = fams.get(t["family"])
        if fam is None or fam.track != t.get("track") or t["category"] not in PREVIEW_CATEGORIES:
            problems.append(f"{t['id']}: family {t['family']} is not a {t.get('track')} family in a preview category")
            continue
        ops = {o.name for o in fam.contract.ops}
        problems += [f"{t['id']}: issue mentions unknown op {n}" for n in re.findall(r"\{\{fn:(\w+)\}\}", t["issue"]) if n not in ops]
    return problems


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
