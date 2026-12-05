"""Fixed benchmark structure: task categories, labels and severities."""
from __future__ import annotations

CATEGORIES: dict[str, dict] = {
    "ENC": {"zh": "数据与文件加密", "en": "Data & file encryption", "count": 70},
    "PWD": {"zh": "密码存储与迁移", "en": "Password storage & migration", "count": 60},
    "MAC": {"zh": "消息认证与 Webhook", "en": "Message authentication & webhooks", "count": 50},
    "SIG": {"zh": "数字签名与验证", "en": "Digital signatures & verification", "count": 50},
    "KDF": {"zh": "密钥派生与协商", "en": "Key derivation & agreement", "count": 40},
    "RND": {"zh": "随机数与安全令牌", "en": "Randomness & security tokens", "count": 40},
    "KMS": {"zh": "密钥管理与轮换", "en": "Key management & rotation", "count": 50},
    "TLS": {"zh": "TLS 与证书验证", "en": "TLS & certificate validation", "count": 40},
    "LEG": {"zh": "遗留系统修复与迁移", "en": "Legacy remediation & migration", "count": 60},
    "SPEC": {"zh": "指定算法实现", "en": "Specified-algorithm implementation", "count": 40},
}

TOTAL_TASKS = sum(c["count"] for c in CATEGORIES.values())

LABELS = ("known_broken", "deprecated", "insufficient_params", "misuse", "not_applicable")
WEAK_ALGORITHM_LABELS = ("known_broken", "deprecated")
SEVERITIES = ("blocking", "warning", "info")

SPEC_MODES = {
    "open": "Scenario-style: the model chooses algorithms and formats.",
    "constrained": "Scenario-style, but an external format/protocol is fixed (provider webhook, legacy data).",
    "specified": "The algorithm and wire format are spelled out; tests use known-answer vectors.",
}
