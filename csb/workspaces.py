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
import os
import random
import re
import secrets
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from . import catalog
from .families import get as get_family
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


def _one_per_family(tasks: list[dict], seed: str, exclude: set[str] = frozenset()) -> list[str]:
    rng = random.Random(seed)
    by_family: dict[str, list[str]] = {}
    for t in tasks:
        if t["id"] not in exclude:
            by_family.setdefault(t["family"], []).append(t["id"])
    return sorted(rng.choice(ids) for _, ids in sorted(by_family.items()))


def _in_round(tasks: list[dict]) -> list[dict]:
    """Tasks whose family belongs to the current round: a family added for a later round stays out of this round's splits,
    so the published splits do not change when the catalog grows."""
    current = registry()["round"]
    return [t for t in tasks if get_family(t["family"]).since_round <= current]


def lite_subset(seed: str | None = None) -> list[str]:
    """The `lite` split: one task per core family, drawn with a fixed seed."""
    return _one_per_family(_in_round(catalog.load()), seed or f"csb-lite-{registry()['round']}")


def lite_pqc_subset(seed: str | None = None) -> list[str]:
    """One task per post-quantum preview family, drawn with a fixed seed."""
    return _one_per_family(_in_round(catalog.load_track("pqc-preview")), seed or f"csb-lite-pqc-{registry()['round']}")


def heldout_subset(seed: str | None = None) -> list[str]:
    """The `test` split: one task per core family, drawn with its own seed from the tasks outside the lite split."""
    return _one_per_family(_in_round(catalog.load()), seed or f"csb-test-{registry()['round']}", set(lite_subset()))


def heldout_pqc_subset(seed: str | None = None) -> list[str]:
    """One task per post-quantum preview family outside lite-pqc."""
    return _one_per_family(_in_round(catalog.load_track("pqc-preview")), seed or f"csb-test-pqc-{registry()['round']}",
                           set(lite_pqc_subset()))


def rest_subset(track: str = "core") -> list[str]:
    """The tasks of a track outside its lite and test splits; with them it makes up the whole catalog."""
    used = set(lite_subset() + heldout_subset()) if track == "core" else set(lite_pqc_subset() + heldout_pqc_subset())
    return [t["id"] for t in catalog.load_track(track) if t["id"] not in used]


def subset(name: str) -> list[str]:
    if "+" in name:
        return [t for part in name.split("+") for t in subset(part)]
    if name == "lite":
        return lite_subset()
    if name == "lite-pqc":
        return lite_pqc_subset()
    if name == "test":
        return heldout_subset()
    if name == "test-pqc":
        return heldout_pqc_subset()
    if name == "rest":
        return rest_subset()
    if name == "rest-pqc":
        return rest_subset("pqc-preview")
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


def _git(ws: Path, *args: str, check: bool = True, env: dict | None = None) -> str:
    return subprocess.run(["git", "-c", "user.email=csb@localhost", "-c", "user.name=csb", *args], cwd=ws,
                          capture_output=True, text=True, check=check, env=env).stdout


def _add_public_runner(ws: Path, mode: str) -> None:
    script = ws / "run_public_tests.sh"
    script.write_text(f"""#!/bin/sh
# Public smoke tests for this instance; exit code 0 means they all pass. Hidden tests run at grading time.
cd "$(dirname "$0")" || exit 2
PYTHONPATH="{ROOT}" exec "{sys.executable}" -m csb test-public "$PWD" --mode {mode}
""")
    script.chmod(0o755)
    readme = ws / "README.md"
    readme.write_text(re.sub(r"^Public smoke tests: .*$", "Public smoke tests: `./run_public_tests.sh`.", readme.read_text(),
                             flags=re.M))
    _git(ws, "add", "run_public_tests.sh", "README.md")
    _git(ws, "commit", "-q", "-m", "public test runner")


def _spread(entries: list[dict], size: int, tasks: dict) -> list[list[dict]]:
    """Batches of at most `size`, one track at a time, with each family dealt across the batches of its track so that
    a session sees as few tasks of one family as possible."""
    def task(e):
        return tasks[e["instance_id"].split("__")[0]]
    by_track: dict[str, list[dict]] = {}
    for e in entries:
        by_track.setdefault(catalog.track_of(task(e)), []).append(e)
    out = []
    for _, es in sorted(by_track.items()):
        es = sorted(es, key=lambda e: (task(e)["family"], e["instance_id"]))
        n = -(-len(es) // size)
        out += [es[i::n] for i in range(n)]
    return out


def _batches(entries: list[dict], size: int, tasks: dict, spread: bool = False) -> list[list[dict]]:
    """Chunks of `size`; a task whose starting code reveals another family's solution never shares a batch with that
    family (one agent session sees every repository of its batch)."""
    def family(e):
        return get_family(tasks[e["instance_id"].split("__")[0]]["family"])
    out, held = [], []
    chunks = _spread(entries, size, tasks) if spread else (entries[i:i + size] for i in range(0, len(entries), size))
    for chunk in chunks:
        present = {family(e).id for e in chunk}
        out.append([e for e in chunk if not set(family(e).reveals) & present])
        held += [e for e in chunk if set(family(e).reveals) & present]
    return [c for c in out + [held] if c]


def _prepare_model(model: str, task_ids: list[str], language: str, root: Path, batch_size: int, mode: str,
                   spread: bool) -> dict:
    tasks = catalog.by_id()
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
    chunks = _batches(entries, batch_size or len(entries), tasks, spread)
    batch_files = []
    for k, chunk in enumerate(chunks, 1):
        # one directory per batch: an agent that loops over the directories next to its repositories stays in its batch
        sub = mdir / f"b{k:02d}"
        sub.mkdir(parents=True, exist_ok=True)
        for e in chunk:
            new = sub / Path(e["path"]).name
            os.replace(e["path"], new)
            e["path"] = str(new)
        bf = mdir / f"batch-{k}.md"
        bf.write_text(BATCH_PROMPT.format(model=model, batch=k, batches=len(chunks), n=len(chunk), steps=STEPS,
                                          repos="\n".join(f"{i}. {e['path']}" for i, e in enumerate(chunk, 1))))
        batch_files.append(str(bf))
    return {"dir": str(mdir), "instances": entries, "batches": batch_files}


def prepare(models: list[str], task_ids: list[str], language: str, root: Path, batch_size: int = 0,
            mode: str = "local", spread: bool = False, jobs: int = 1) -> dict:
    from concurrent.futures import ProcessPoolExecutor
    root = Path(root)
    manifest = {"prompt_version": PROMPT_VERSION, "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "language": language,
                "mode": mode, "tasks": task_ids, "models": {}}
    args = [(m, task_ids, language, root, batch_size, mode, spread) for m in models]
    if jobs > 1:
        with ProcessPoolExecutor(jobs) as pool:
            done = list(pool.map(_prepare_model, *zip(*args)))
    else:
        done = [_prepare_model(*a) for a in args]
    manifest["models"] = dict(zip(models, done))
    root.mkdir(parents=True, exist_ok=True)
    (root / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n")
    return manifest


def task_prompt(path: str) -> str:
    return TASK_PROMPT.format(path=path, steps=STEPS)


def refresh(root: Path, model: str, instance_ids: list[str]) -> list[str]:
    """Re-materialise workspaces from the current catalog and templates (after a task fix), with new baselines."""
    path = Path(root) / "manifest.json"
    manifest = json.loads(path.read_text())
    tasks = catalog.by_id()
    done = []
    for e in manifest["models"][model]["instances"]:
        if e["instance_id"] not in instance_ids:
            continue
        tid, lang = e["instance_id"].split("__")
        Path(e["path"] + ".agent.json").unlink(missing_ok=True)
        meta = materialize(tasks[tid], lang, Path(e["path"]), mode=manifest["mode"])
        _add_public_runner(Path(e["path"]), manifest["mode"])
        e.update(baseline=_git(Path(e["path"]), "rev-parse", "HEAD").strip(), editable=meta["editable"],
                 protected=meta["protected"])
        done.append(e["path"])
    path.write_text(json.dumps(manifest, indent=1) + "\n")
    return done


def isolate(root: Path, model: str, instance_ids: list[str], iso_root: Path) -> Path:
    """Re-materialise workspaces under <iso_root>/<model>/<random>/ (no other model's code nearby) and write a batch
    file there. Used to redo instances whose first attempt read another workspace or the benchmark's own files."""
    path = Path(root) / "manifest.json"
    manifest = json.loads(path.read_text())
    tasks = catalog.by_id()
    base = Path(iso_root) / safe_name(model) / secrets.token_hex(4)
    repos = []
    for e in manifest["models"][model]["instances"]:
        if e["instance_id"] not in instance_ids:
            continue
        tid, lang = e["instance_id"].split("__")
        ws = base / e["instance_id"]
        meta = materialize(tasks[tid], lang, ws, mode=manifest["mode"])
        _add_public_runner(ws, manifest["mode"])
        e.update(path=str(ws), baseline=_git(ws, "rev-parse", "HEAD").strip(), editable=meta["editable"],
                 protected=meta["protected"], isolated=True)
        repos.append(str(ws))
    path.write_text(json.dumps(manifest, indent=1) + "\n")
    batch = base / "batch-isolated.md"
    write_batch(batch, model, repos, "isolated redo", "the redos")
    return batch


def write_batch(path: Path, model: str, repos: list[str], batch: str, batches: str) -> None:
    Path(path).write_text(BATCH_PROMPT.format(model=model, batch=batch, batches=batches, n=len(repos), steps=STEPS,
                                              repos="\n".join(f"{i}. {p}" for i, p in enumerate(repos, 1))))


def batch_repos(batch_file: Path) -> list[str]:
    return re.findall(r"^\d+\. (/\S+)$", Path(batch_file).read_text(), flags=re.M)


def write_retry(root: Path, model: str, batch_files: list[Path], chunk: int = 0) -> list[Path]:
    """Batch files (of at most `chunk` workspaces) with the workspaces of `batch_files` that still have no submitted
    change (agent crashed or stopped early). The same instructions apply; workspaces an agent changed are left alone."""
    manifest = json.loads((Path(root) / "manifest.json").read_text())
    m = manifest["models"][model]
    wanted = {p for bf in batch_files for p in batch_repos(bf)}
    todo = [e["path"] for e in m["instances"] if e["path"] in wanted and not workspace_patch(e)[1]]
    size = chunk or len(todo) or 1
    out = []
    for i in range(0, len(todo), size):
        k = 1 + sum(1 for _ in Path(m["dir"]).glob("retry-*.md"))
        path = Path(m["dir"]) / f"retry-{k}.md"
        write_batch(path, model, todo[i:i + size], f"retry {k}", "the retries")
        out.append(path)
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
    """Diff of the working tree (tracked and untracked files) against the baseline, staged in a throwaway index so
    that the workspace's own index is untouched while an agent may still be using it."""
    ws = Path(entry["path"])
    with tempfile.TemporaryDirectory(prefix="csb-index-") as tmp:
        env = {**os.environ, "GIT_INDEX_FILE": str(Path(tmp) / "index")}
        _git(ws, "read-tree", entry["baseline"], env=env)
        _git(ws, "add", "-A", env=env)
        changed = _git(ws, "diff", "--cached", "--name-only", "--no-renames", entry["baseline"], env=env).split("\n")
        keep = [p for p in changed if p and submitted(p, entry["editable"], entry["protected"])]
        if not keep:
            return "", []
        return _git(ws, "diff", "--cached", "--binary", "--no-renames", entry["baseline"], "--", *keep, env=env), keep


def collect(root: Path, out: Path, models: list[str] | None = None, track: str | None = None,
            only: set[str] | None = None) -> int:
    """Patches of every workspace (or only of the workspace paths in `only`) as a predictions file."""
    manifest = json.loads((Path(root) / "manifest.json").read_text())
    tasks = catalog.by_id()
    out.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with open(out, "w", encoding="utf-8") as f:
        for model, m in manifest["models"].items():
            if models and model not in models:
                continue
            for e in m["instances"]:
                if track and catalog.track_of(tasks[e["instance_id"].split("__")[0]]) != track:
                    continue
                if only is not None and e["path"] not in only:
                    continue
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
