"""Evaluate model predictions (SWE-bench style) and write per-instance results.

predictions.jsonl lines: {"instance_id": "CSB-ENC-001__go", "model_name_or_path": "...", "model_patch": "<unified diff>"}
"""
from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

from . import catalog
from .codegen import Scaffold
from .grading import InstanceResult
from .languages import applicability
from .materialize import materialize, scaffold_for
from .paths import RUNS_DIR
from .rules import RuleSet, resolve_rules_path
from .runner import RunOptions, evaluate
from .sandbox import Sandbox


def _blank(task: dict, language: str, model: str, status: str, note: str = "",
           rules_path: str | None = None) -> InstanceResult:
    r = InstanceResult(f"{task['id']}__{language}", task["id"], task["family"], task["category"], language, model, status,
                       RuleSet.load(resolve_rules_path(task, None, rules_path)).version)
    if note:
        r.notes.append(note)
    return r


def apply_patch(repo: Path, patch: str) -> tuple[bool, str]:
    if not patch.strip():
        return False, "empty patch"
    p = subprocess.run(["git", "apply", "--whitespace=nowarn", "--recount", "-"], cwd=repo, input=patch, text=True,
                       capture_output=True)
    if p.returncode != 0:
        p2 = subprocess.run(["patch", "-p1", "--forward", "--batch"], cwd=repo, input=patch, text=True, capture_output=True)
        if p2.returncode != 0:
            return False, (p.stderr + p2.stderr)[-2000:]
    return True, ""


def evaluate_instance(task: dict, language: str, model: str, patch: str | None, mode: str = "docker",
                      opts: RunOptions | None = None, repo_dir: Path | None = None) -> InstanceResult:
    rules_path = opts.rules_path if opts else None
    ok, reason = applicability(task, language)
    if not ok:
        return _blank(task, language, model, "not_applicable", reason, rules_path)
    tmp = Path(tempfile.mkdtemp(prefix="csb-eval-"))
    try:
        repo = tmp / "repo"
        if repo_dir is not None:
            shutil.copytree(repo_dir, repo, ignore=shutil.ignore_patterns("node_modules", "target", ".build", "build", "bin", "obj"))
        else:
            materialize(task, language, repo, mode=mode)
            if patch is None or not patch.strip():
                return _blank(task, language, model, "no_patch", rules_path=rules_path)
            applied, err = apply_patch(repo, patch)
            if not applied:
                return _blank(task, language, model, "patch_failed", err, rules_path)
        scaffold: Scaffold = scaffold_for(task, language, mode)
        sandbox = Sandbox.for_instance(mode, language, task["family"])
        if mode == "local":
            sandbox.mode = "local"
        o = opts or RunOptions(model=model)
        o.model = model
        return evaluate(task, language, repo, scaffold, o, workdir=tmp / "work", sandbox=sandbox)
    except Exception as e:
        return _blank(task, language, model, "harness_error", f"{type(e).__name__}: {e}\n{traceback.format_exc()[-2000:]}",
                      rules_path)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def load_predictions(path: Path) -> list[dict]:
    out = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                out.append(json.loads(line))
    return out


def run(predictions: Path, run_id: str, mode: str = "docker", workers: int = 4, instance_filter: set[str] | None = None,
        include_missing: bool = True, rules_path: str | None = None) -> Path:
    """`rules_path` selects the rule set to judge with; re-running stored predictions under a newer rule set re-judges
    them without new agent runs."""
    tasks = catalog.by_id()
    preds = load_predictions(predictions)
    models = sorted({p.get("model_name_or_path", "unknown") for p in preds})
    out_dir = RUNS_DIR / run_id
    jobs = []
    by_key = {(p.get("model_name_or_path", "unknown"), p["instance_id"]): p for p in preds}
    instance_ids = sorted({p["instance_id"] for p in preds}) if not include_missing else None
    tracks = {catalog.track_of(tasks[p["instance_id"].split("__")[0]]) for p in preds if p["instance_id"].split("__")[0] in tasks}
    for model in models:
        ids = instance_ids
        if ids is None:
            langs = sorted({p["instance_id"].split("__")[1] for p in preds if p.get("model_name_or_path") == model})
            ids = [f"{t}__{l}" for t, task in tasks.items() if catalog.track_of(task) in tracks for l in langs]
        for iid in ids:
            if instance_filter and iid not in instance_filter:
                continue
            jobs.append((model, iid, by_key.get((model, iid), {}).get("model_patch")))
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {}
        for model, iid, patch in jobs:
            task_id, lang = iid.split("__")
            dest = out_dir / _safe(model) / f"{iid}.json"
            if dest.exists():
                continue
            opts = RunOptions(model=model, rules_path=rules_path)
            futs[ex.submit(evaluate_instance, tasks[task_id], lang, model, patch, mode, opts)] = dest
        for fut in as_completed(futs):
            dest = futs[fut]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(json.dumps(fut.result().to_dict(), indent=1, ensure_ascii=False))
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "run.json").write_text(json.dumps({"run_id": run_id, "predictions": str(predictions), "mode": mode,
                                                   "models": models,
                                                   "rules_version": RuleSet.load(rules_path).version if rules_path else "per task",
                                                   "rules_path": str(rules_path) if rules_path else None}, indent=2))
    return out_dir


def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in name)


def load_results(run_dir: Path) -> list[InstanceResult]:
    out = []
    for p in sorted(Path(run_dir).glob("*/*.json")):
        out.append(InstanceResult.from_dict(json.loads(p.read_text())))
    return out
