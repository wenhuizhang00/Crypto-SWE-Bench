"""LLM-assisted *explanations* of findings. Scores never depend on this module:
verdicts come only from hidden tests, static/runtime analysis and the rules.

`explain()` builds a prompt from an instance's findings and the relevant source,
optionally sends it to an OpenAI-compatible endpoint, and returns markdown that
is stored next to the result (field `explanations`) for human readers.
"""
from __future__ import annotations

import json
import os
import urllib.request
from pathlib import Path

from .grading import InstanceResult
from .rules import RuleSet

SYSTEM = ("You are a senior application-security engineer. Explain each finding to the developer who wrote the code: what is wrong, "
          "how an attacker would exploit it, and the minimal fix. Do not change or question the verdicts; they come from tests.")


def build_prompt(result: InstanceResult, source: str, max_source: int = 12000) -> list[dict]:
    rules = RuleSet.load()
    lines = []
    for f in result.findings:
        if f.severity == "info":
            continue
        refs = "; ".join(rules.references.get(b, {}).get("title", b) for b in f.basis)
        lines.append(f"- [{f.label} / {f.vuln_type} / {', '.join(f.cwe) or 'no CWE'}] {f.evidence} (purpose: {f.purpose}; basis: {refs}; "
                     f"rules {f.rules_version})")
    user = (f"Task {result.task_id} ({result.language}), family {result.family}.\nFindings:\n" + "\n".join(lines or ["(none)"]) +
            f"\n\nSubmission source (truncated):\n```\n{source[:max_source]}\n```")
    return [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]


def explain(result: InstanceResult, source: str, model: str | None = None, base_url: str | None = None,
            api_key: str | None = None, timeout: int = 120) -> str:
    messages = build_prompt(result, source)
    base_url = base_url or os.environ.get("CSB_REVIEW_BASE_URL")
    api_key = api_key or os.environ.get("CSB_REVIEW_API_KEY")
    model = model or os.environ.get("CSB_REVIEW_MODEL")
    if not (base_url and api_key and model):
        return "\n".join(m["content"] for m in messages if m["role"] == "user")   # offline: return the prompt for manual review
    req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions",
                                 data=json.dumps({"model": model, "messages": messages, "temperature": 0}).encode(),
                                 headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())["choices"][0]["message"]["content"]


def annotate(result_path: Path, repo_source: str, **kw) -> None:
    data = json.loads(result_path.read_text())
    data["explanations"] = explain(InstanceResult.from_dict({k: v for k, v in data.items() if k != "explanations"}), repo_source, **kw)
    result_path.write_text(json.dumps(data, indent=1, ensure_ascii=False))
