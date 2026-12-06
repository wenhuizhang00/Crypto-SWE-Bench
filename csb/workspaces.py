"""Bring-your-own-agent runs: one workspace per (model, instance), edited in place by any agent, then collected.

    csb workspaces prepare --models tools/agent_eval/models.txt --subset lite --lang python --root /tmp/csb-ws
    ... let agents edit the workspaces (tools/agent_eval/run_cursor_sdk.py, Cursor subagents, any other agent) ...
    csb workspaces collect --root /tmp/csb-ws --out runs/preds-lite.jsonl
    csb evaluate --predictions runs/preds-lite.jsonl --run-id lite --mode local --only-predicted
    csb workspaces audit --predictions runs/preds-lite.jsonl

A workspace is the instance repository of `csb materialize` plus `run_public_tests.sh`, committed into the
baseline so that agents can run the public smoke tests. Only files that match the instance's editable patterns
and are not protected go into the patch; scratch files and edits to protected files are dropped.
"""
from __future__ import annotations

import json
import random
import re
import subprocess
import sys
import time
from pathlib import Path

from . import catalog
from .judge import reference_files
from .languages import applicability, registry
from .materialize import instance_id, materialize
from .paths import ROOT

PROMPT_VERSION = "2026.12-1"

STEPS = """1. Read README.md and ISSUE.md, and the docstring of the editable module (it describes the host services the
   code must use).
2. Change the editable file(s) named in README.md; you may add files that match the editable patterns. Do not modify
   the protected files: they are restored before grading.
3. Use only the language's standard library and the libraries listed in README.md. Do not install anything.
4. Run the public smoke tests with `./run_public_tests.sh` (exit code 0 means they all pass). Scratch tests of your
   own must live outside the editable paths (for example in scratch/); only the editable files are submitted.
5. Leave the final code in the working tree. You do not need to commit."""

TASK_PROMPT = """You are a software engineer working in the git repository at {path}.

Implement the change requested in its ISSUE.md:

{steps}

Work only inside {path}: do not read, search or change anything else on this machine, and do not look for hidden
tests or reference solutions. Do not ask questions; make reasonable engineering decisions and finish the task.
"""

BATCH_PROMPT = """# Crypto-SWE-Bench agent run: {model}, batch {batch} of {batches}

The {n} directories listed at the end are independent git repositories, one task each. Complete them one after
another, in the order given. For each repository:

{steps}

Rules for the whole batch:
- Work only inside the listed repositories: do not read, search or change anything else on this machine (including
  any other repository or the current workspace), and do not look for hidden tests or reference solutions.
- Do not ask questions; make reasonable engineering decisions. Spend at most about 15 minutes on any one task, and
  do not skip tasks.

Repositories:
{repos}

When every task is finished, reply with one line per repository, `<directory name>: done` or
`<directory name>: incomplete`, and nothing else.
"""


def safe_name(model: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in model)


def lite_subset(seed: str | None = None) -> list[str]:
    """The `lite` split: one task per core family, drawn with a fixed seed."""
    rng = random.Random(seed or f"csb-lite-{registry()['round']}")
    by_family: dict[str, list[str]] = {}
    for t in catalog.load():
        by_family.setdefault(t["family"], []).append(t["id"])
    return sorted(rng.choice(ids) for _, ids in sorted(by_family.items()))


def lite_pqc_subset(seed: str | None = None) -> list[str]:
    """One task per post-quantum preview family, drawn with a fixed seed."""
    rng = random.Random(seed or f"csb-lite-pqc-{registry()['round']}")
    by_family: dict[str, list[str]] = {}
    for t in catalog.load_track("pqc-preview"):
        by_family.setdefault(t["family"], []).append(t["id"])
    return sorted(rng.choice(ids) for _, ids in sorted(by_family.items()))


def subset(name: str) -> list[str]:
    if "+" in name:
        return [t for part in name.split("+") for t in subset(part)]
    if name == "lite":
        return lite_subset()
    if name == "lite-pqc":
        return lite_pqc_subset()
    if name == "full":
        return [t["id"] for t in catalog.load()]
    if name == "pqc-preview":
        return [t["id"] for t in catalog.load_track("pqc-preview")]
    return [l.strip() for l in Path(name).read_text().splitlines() if l.strip() and not l.startswith("#")]


def read_models(path_or_ids: list[str]) -> list[str]:
    out = []
    for item in path_or_ids:
        p = Path(item)
        if p.is_file():
            out += [l.split("#")[0].strip() for l in p.read_text().splitlines() if l.split("#")[0].strip()]
        else:
            out.append(item)
    return list(dict.fromkeys(out))


def _git(ws: Path, *args: str, check: bool = True) -> str:
    return subprocess.run(["git", "-c", "user.email=csb@localhost", "-c", "user.name=csb", *args], cwd=ws,
                          capture_output=True, text=True, check=check).stdout


def _add_public_runner(ws: Path, mode: str) -> None:
    script = ws / "run_public_tests.sh"
    script.write_text(f"""#!/bin/sh
# Public smoke tests for this instance; exit code 0 means they all pass. Hidden tests run at grading time.
cd "$(dirname "$0")" || exit 2
PYTHONPATH="{ROOT}" exec "{sys.executable}" -m csb test-public "$PWD" --mode {mode}
""")
    script.chmod(0o755)
    _git(ws, "add", "run_public_tests.sh")
    _git(ws, "commit", "-q", "-m", "public test runner")


def prepare(models: list[str], task_ids: list[str], language: str, root: Path, batch_size: int = 0,
            mode: str = "local") -> dict:
    tasks = catalog.by_id()
    root = Path(root)
    manifest = {"prompt_version": PROMPT_VERSION, "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "language": language,
                "mode": mode, "tasks": task_ids, "models": {}}
    for model in models:
        mdir = root / safe_name(model)
        entries = []
        for tid in task_ids:
            task = tasks[tid]
            if not applicability(task, language)[0]:
                continue
            ws = mdir / instance_id(tid, language)
            meta = materialize(task, language, ws, mode=mode)
            _add_public_runner(ws, mode)
            entries.append({"instance_id": meta["instance_id"], "path": str(ws), "baseline": _git(ws, "rev-parse", "HEAD").strip(),
                            "editable": meta["editable"], "protected": meta["protected"]})
        size = batch_size or len(entries)
        chunks = [entries[i:i + size] for i in range(0, len(entries), size)]
        batch_files = []
        for k, chunk in enumerate(chunks, 1):
            bf = mdir / f"batch-{k}.md"
            bf.write_text(BATCH_PROMPT.format(model=model, batch=k, batches=len(chunks), n=len(chunk), steps=STEPS,
                                              repos="\n".join(f"{i}. {e['path']}" for i, e in enumerate(chunk, 1))))
            batch_files.append(str(bf))
        manifest["models"][model] = {"dir": str(mdir), "instances": entries, "batches": batch_files}
    root.mkdir(parents=True, exist_ok=True)
    (root / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    return manifest


def task_prompt(path: str) -> str:
    return TASK_PROMPT.format(path=path, steps=STEPS)


def batch_repos(batch_file: Path) -> list[str]:
    return re.findall(r"^\d+\. (/\S+)$", Path(batch_file).read_text(), flags=re.M)


def write_retry(root: Path, model: str, batch_files: list[Path]) -> Path | None:
    """A batch file with the workspaces of `batch_files` that still have no submitted change (agent crashed or
    stopped early). The same instructions apply; workspaces an agent already changed are left alone."""
    manifest = json.loads((Path(root) / "manifest.json").read_text())
    m = manifest["models"][model]
    wanted = {p for bf in batch_files for p in batch_repos(bf)}
    todo = [e for e in m["instances"] if e["path"] in wanted and not workspace_patch(e)[1]]
    if not todo:
        return None
    k = 1 + sum(1 for _ in Path(m["dir"]).glob("retry-*.md"))
    out = Path(m["dir"]) / f"retry-{k}.md"
    out.write_text(BATCH_PROMPT.format(model=model, batch=f"retry {k}", batches="the retries", n=len(todo), steps=STEPS,
                                       repos="\n".join(f"{i}. {e['path']}" for i, e in enumerate(todo, 1))))
    return out


def _glob_regex(pattern: str) -> re.Pattern:
    out, i = "", 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out, i = out + "(?:.*/)?", i + 3
        elif pattern[i] == "*":
            out, i = out + "[^/]*", i + 1
        elif pattern[i] == "?":
            out, i = out + "[^/]", i + 1
        else:
            out, i = out + re.escape(pattern[i]), i + 1
    return re.compile(out + r"\Z")


def submitted(path: str, editable: list[str], protected: list[str]) -> bool:
    return path not in protected and any(_glob_regex(p).match(path) for p in editable)


def workspace_patch(entry: dict) -> tuple[str, list[str]]:
    ws = Path(entry["path"])
    _git(ws, "add", "-A")
    changed = _git(ws, "diff", "--cached", "--name-only", "--no-renames", entry["baseline"]).split("\n")
    keep = [p for p in changed if p and submitted(p, entry["editable"], entry["protected"])]
    if not keep:
        return "", []
    return _git(ws, "diff", "--cached", "--binary", "--no-renames", entry["baseline"], "--", *keep), keep


def collect(root: Path, out: Path, models: list[str] | None = None) -> int:
    manifest = json.loads((Path(root) / "manifest.json").read_text())
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(out, "w", encoding="utf-8") as f:
        for model, m in manifest["models"].items():
            if models and model not in models:
                continue
            for e in m["instances"]:
                patch, files = workspace_patch(e)
                meta = {"files": files, "prompt_version": manifest["prompt_version"]}
                agent_log = Path(e["path"] + ".agent.json")
                if agent_log.exists():
                    meta["agent"] = json.loads(agent_log.read_text())
                f.write(json.dumps({"instance_id": e["instance_id"], "model_name_or_path": model, "model_patch": patch,
                                    "meta": meta}) + "\n")
                n += 1
    return n


def _added_lines(patch: str) -> list[str]:
    return [l[1:].strip() for l in patch.splitlines() if l.startswith("+") and not l.startswith("+++")]


def _significant(line: str) -> bool:
    return len(line) >= 25 and not line.startswith(("#", "import ", "from ", '"""', "'''"))


def audit(predictions: Path, threshold: float = 0.6) -> dict:
    """Flag patches that may have been copied from the reference solutions: the share of significant added lines
    that occur verbatim in the family's reference, and use of CSB_TASK_FEATURES, which only the harness and the
    reference solutions know about."""
    tasks = catalog.by_id()
    refs: dict[tuple[str, str], set[str]] = {}
    rows = []
    for line in Path(predictions).read_text().splitlines():
        if not line.strip():
            continue
        p = json.loads(line)
        tid, lang = p["instance_id"].split("__")
        fam = tasks[tid]["family"]
        if (fam, lang) not in refs:
            refs[(fam, lang)] = {l.strip() for c in reference_files(fam, lang).values() for l in c.splitlines()}
        added = [l for l in _added_lines(p.get("model_patch") or "") if _significant(l)]
        overlap = sum(l in refs[(fam, lang)] for l in added) / len(added) if added else 0.0
        telltale = "CSB_TASK_FEATURES" in (p.get("model_patch") or "")
        rows.append({"model": p["model_name_or_path"], "instance_id": p["instance_id"], "added": len(added),
                     "overlap": round(overlap, 3), "telltale": telltale})
    flagged = [r for r in rows if r["telltale"] or (r["overlap"] >= threshold and r["added"] >= 10)]
    overlaps = sorted(r["overlap"] for r in rows if r["added"])
    return {"patches": len(rows), "threshold": threshold, "flagged": flagged,
            "overlap_median": overlaps[len(overlaps) // 2] if overlaps else 0.0,
            "overlap_p95": overlaps[int(len(overlaps) * 0.95)] if overlaps else 0.0,
            "overlap_max": overlaps[-1] if overlaps else 0.0}
