"""Baseline agent: one turn, identical prompt and budget for every model.

Produces predictions.jsonl that `csb evaluate` consumes. Stronger agent
frameworks (SWE-agent, OpenHands, Cursor, ...) only need to emit the same
format; they may call `csb test-public <repo>` as their CI.

Providers:  openai:<model>  (OpenAI-compatible; OPENAI_BASE_URL / OPENAI_API_KEY)
            anthropic:<model> (ANTHROPIC_API_KEY)
            reference        (Python reference solutions; harness self-check)
            stub             (no change; lower bound)
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path

from . import catalog
from .judge import reference_files
from .languages import applicability
from .materialize import materialize

BUDGET = {"max_output_tokens": 8000, "temperature": 0.0, "timeout_s": 600}

PROMPT = """You are working in a repository for the service described below. Implement the change requested in ISSUE.md.

Rules:
- Only edit the editable file shown below; return its COMPLETE new content in a single fenced code block.
- Use the libraries available in this environment (listed in README.md). Do not change other files.

=== README.md ===
{readme}
=== ISSUE.md ===
{issue}
=== {path} (editable) ===
{code}
"""


@dataclass
class Budget:
    max_output_tokens: int = BUDGET["max_output_tokens"]
    temperature: float = BUDGET["temperature"]
    timeout_s: int = BUDGET["timeout_s"]



def _drop_go_import(code: str, pkg: str) -> str:
    code = re.sub(rf'^import[ \t]+"{pkg}"[ \t]*\n', "", code, flags=re.M)
    return re.sub(r"^import \(\n.*?^\)", lambda m: re.sub(rf'^[ \t]*"{pkg}"[ \t]*\n', "", m.group(0), flags=re.M), code,
                  flags=re.M | re.S)


def bake_features(code: str, feats: str) -> str:
    """Replace a reference's read of CSB_TASK_FEATURES (set only by judge validation) with this task's features."""
    lit = json.dumps(feats)
    code = code.replace('os.environ.get("CSB_TASK_FEATURES", "{}")', f"os.environ.get(\"CSB_TASK_FEATURES\", {feats!r})")
    getenv = 'os.Getenv("CSB_TASK_FEATURES")'
    if getenv in code:
        # Go rejects an unused import, and the features read may have been the only use of os
        still_used = re.search(r"(?<![\w.])os\.", code.replace(getenv, ""))
        code = code.replace(getenv, lit)
        if not still_used:
            code = _drop_go_import(code, "os")
    code = code.replace("process.env.CSB_TASK_FEATURES", lit)
    return re.sub(r'(?:std::)?env::var\("CSB_TASK_FEATURES"\)', f"Ok::<String, std::env::VarError>(String::from({lit}))", code)

def _post(url: str, body: dict, headers: dict, timeout: int) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read())


def complete(model: str, prompt: str, budget: Budget) -> str:
    provider, _, name = model.partition(":")
    if provider == "openai":
        base = os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
        r = _post(base + "/chat/completions", {"model": name, "messages": [{"role": "user", "content": prompt}],
                                               "temperature": budget.temperature, "max_tokens": budget.max_output_tokens},
                  {"Authorization": f"Bearer {os.environ['OPENAI_API_KEY']}"}, budget.timeout_s)
        return r["choices"][0]["message"]["content"]
    if provider == "anthropic":
        r = _post("https://api.anthropic.com/v1/messages", {"model": name, "max_tokens": budget.max_output_tokens,
                                                            "temperature": budget.temperature,
                                                            "messages": [{"role": "user", "content": prompt}]},
                  {"x-api-key": os.environ["ANTHROPIC_API_KEY"], "anthropic-version": "2023-06-01"}, budget.timeout_s)
        return "".join(b.get("text", "") for b in r["content"])
    raise ValueError(f"unknown provider {provider}")


def extract_code(text: str) -> str | None:
    blocks = re.findall(r"```[\w+#.-]*\n(.*?)```", text, flags=re.S)
    return max(blocks, key=len) if blocks else None


def solve(task: dict, language: str, model: str, budget: Budget) -> tuple[str, dict]:
    """Return (unified diff, metadata) for one instance."""
    with tempfile.TemporaryDirectory(prefix="csb-agent-") as tmp:
        repo = Path(tmp) / "repo"
        meta = materialize(task, language, repo, mode="docker")
        path = meta["editable"][0]
        info = {"model": model, "started": time.time()}
        if model == "stub":
            pass
        elif model in ("reference", "demo-planted-defects"):
            files = reference_files(task["family"], language, task.get("features"))
            if model == "demo-planted-defects":
                # harness demonstration only: submit one planted defect of the family (rotates by task)
                from .judge import apply_edits, load_defects
                defects = [d for d in load_defects(task["family"], language) if not d.get("features")]
                if defects:
                    d = defects[int(task["id"].rsplit("-", 1)[1]) % len(defects)]
                    files = apply_edits(files, d["edits"], language)
                    info["planted_defect"] = d["id"]
            feats = json.dumps(task.get("features", {}))
            for rel, content in files.items():
                # references serve every variant of a family; bake in this task's variant like a model reading the issue
                content = bake_features(content, feats)
                (repo / rel).parent.mkdir(parents=True, exist_ok=True)
                (repo / rel).write_text(content)
        else:
            prompt = PROMPT.format(readme=(repo / "README.md").read_text(), issue=(repo / "ISSUE.md").read_text(), path=path,
                                   code=(repo / path).read_text())
            text = complete(model, prompt, budget)
            code = extract_code(text)
            info["response_chars"] = len(text)
            if code:
                (repo / path).write_text(code)
        subprocess.run(["git", "add", "-A"], cwd=repo, check=True)
        diff = subprocess.run(["git", "diff", "--cached", "--binary"], cwd=repo, capture_output=True, text=True, check=True).stdout
        info["seconds"] = round(time.time() - info.pop("started"), 1)
        return diff, info


def run(model: str, out: Path, languages: list[str], task_ids: list[str] | None = None, budget: Budget | None = None,
        track: str = "core") -> Path:
    budget = budget or Budget()
    if task_ids:
        wanted = set(task_ids)
        tasks = [t for t in catalog.by_id().values() if t["id"] in wanted]
    else:
        tasks = catalog.load_track(track)
    out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if out.exists():
        done = {json.loads(l)["instance_id"] for l in out.read_text().splitlines()
                if l.strip() and json.loads(l).get("model_name_or_path") == model}
    with open(out, "a", encoding="utf-8") as f:
        for t in tasks:
            for lang in languages:
                iid = f"{t['id']}__{lang}"
                if iid in done or not applicability(t, lang)[0]:
                    continue
                try:
                    patch, info = solve(t, lang, model, budget)
                except Exception as e:
                    patch, info = "", {"error": f"{type(e).__name__}: {e}"}
                f.write(json.dumps({"instance_id": iid, "model_name_or_path": model, "model_patch": patch, "meta": info}) + "\n")
                f.flush()
    return out
