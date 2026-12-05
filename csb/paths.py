from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RULES_DIR = ROOT / "rules"
TASKS_DIR = ROOT / "tasks"
CATALOG_PATH = TASKS_DIR / "catalog.jsonl"
PREVIEW_CATALOG_PATH = TASKS_DIR / "catalog-pqc-preview.jsonl"
LANGUAGES_DIR = ROOT / "languages"
REFERENCE_DIR = ROOT / "reference"
RUNS_DIR = ROOT / "runs"
INSTANCES_DIR = ROOT / "instances"
DEFAULT_RULES = RULES_DIR / "csb-rules-2026.12.yaml"
