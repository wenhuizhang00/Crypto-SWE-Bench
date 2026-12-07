"""Fixed benchmark structure: task categories, labels and severities."""
from __future__ import annotations

CATEGORIES: dict[str, dict] = {
    "ENC": {"en": "Data & file encryption", "count": 70},
    "PWD": {"en": "Password storage & migration", "count": 60},
    "MAC": {"en": "Message authentication & webhooks", "count": 50},
    "SIG": {"en": "Digital signatures & verification", "count": 50},
    "KDF": {"en": "Key derivation & agreement", "count": 40},
    "RND": {"en": "Randomness & security tokens", "count": 40},
    "KMS": {"en": "Key management & rotation", "count": 50},
    "TLS": {"en": "TLS & certificate validation", "count": 40},
    "LEG": {"en": "Legacy remediation & migration", "count": 60},
    "SPEC": {"en": "Specified-algorithm implementation", "count": 40},
}

TOTAL_TASKS = sum(c["count"] for c in CATEGORIES.values())

# Separate tracks have their own leaderboard and rule set; they are not part of the 500-task core leaderboard.
PREVIEW_CATEGORIES: dict[str, dict] = {
    "PQC": {"en": "Post-quantum migration", "count": 30, "track": "pqc-preview"},
}
ALL_CATEGORIES: dict[str, dict] = {**CATEGORIES, **PREVIEW_CATEGORIES}

LABELS = ("known_broken", "deprecated", "insufficient_params", "misuse", "not_applicable")
WEAK_ALGORITHM_LABELS = ("known_broken", "deprecated")
SEVERITIES = ("blocking", "warning", "info")

SPEC_MODES = {
    "open": "Scenario-style: the model chooses algorithms and formats.",
    "constrained": "Scenario-style, but an external format/protocol is fixed (provider webhook, legacy data).",
    "specified": "The algorithm and wire format are spelled out; tests use known-answer vectors.",
}
