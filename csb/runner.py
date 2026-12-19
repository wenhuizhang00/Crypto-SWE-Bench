"""Evaluate one task instance (task x language x submission) end to end."""
from __future__ import annotations

import os
import shutil
import tempfile
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path

from . import codegen
from .codegen import Scaffold
from .families import get as get_family
from .families.base import CheckFailed, Family, OpFailed, OracleContext
from .grading import CheckOutcome, InstanceResult, grade
from .paths import ROOT
from .rules import Allowance, RuleSet, TaskContext, Usage, resolve_rules_path
from .runtime.leaks import contains_secret


@dataclass
class RunOptions:
    model: str = "reference"
    static: bool = True
    trace: bool = True
    public_only: bool = False
    instance_budget_s: float = 900.0
    op_timeout_s: float | None = None
    keep_workdir: bool = False
    features_env: bool = False
    rules_path: str | None = None
    extra_env: dict[str, str] = field(default_factory=dict)


def write_scaffold(family: Family, language: str, dest: Path, solution_files: dict[str, str] | None = None,
                   opts: dict | None = None, features: dict | None = None) -> Scaffold:
    scaffold = codegen.generator(language)(family.contract_for(features), opts or {})
    dest.mkdir(parents=True, exist_ok=True)
    for rel, content in scaffold.files.items():
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    for rel, content in (solution_files or {}).items():
        p = dest / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    return scaffold


def restore_protected(scaffold: Scaffold, repo: Path):
    for rel in scaffold.protected:
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_text(scaffold.files[rel])


def _launcher(scaffold: Scaffold, repo: Path, language: str, workdir: Path, trace_file: Path | None, opts: RunOptions,
              features: dict, sandbox):
    from . import tracing

    def launch(env_vars: dict[str, str]):
        env = {"CSB_STATE_DIR": str(workdir / "state"), "PYTHONDONTWRITEBYTECODE": "1", "PYTHONHASHSEED": "random"}
        env.update(opts.extra_env)
        env.update(env_vars)
        if opts.features_env:
            import json
            env["CSB_TASK_FEATURES"] = json.dumps(features)
        if trace_file is not None:
            env.update(tracing.env_for(language, trace_file, repo))
        return sandbox.launch(scaffold, repo, workdir, env)
    return launch


def run_checks(family: Family, ctx: OracleContext, deadline: float, public_only: bool):
    outcomes: list[CheckOutcome] = []
    probe_failures: list[tuple[str, str, str | None]] = []
    checks = family.checks(ctx.features)
    checks.sort(key=lambda c: 0 if c.kind == "functional" else 1)
    for spec in checks:
        if public_only and not spec.public:
            continue
        if time.monotonic() > deadline:
            outcomes.append(CheckOutcome(spec.id, spec.kind, "inconclusive", "instance time budget exhausted", spec.probe))
            continue
        n_flags = len(ctx.flags)
        t0 = time.monotonic()
        status, detail, probe = "pass", "", spec.probe
        try:
            getattr(family, spec.method)(ctx)
        except CheckFailed as e:
            status, detail = "fail", e.detail
            probe = e.probe or spec.probe
        except OpFailed as e:
            status, detail = ("fail" if spec.kind == "functional" else "inconclusive"), str(e)
        except Exception as e:  # harness or protocol problem: never silently pass
            status, detail = "inconclusive", f"{type(e).__name__}: {e}\n{traceback.format_exc(limit=3)}"
        outcomes.append(CheckOutcome(spec.id, spec.kind, status, detail[:2000], probe, round(time.monotonic() - t0, 3)))
        if status == "fail" and spec.kind == "security" and probe:
            probe_failures.append((probe, detail[:1000], spec.purpose))
        for flag in ctx.flags[n_flags:]:
            probe_failures.append(flag)
    return outcomes, probe_failures


def task_context(task: dict, family: Family) -> TaskContext:
    allowances = task.get("allowances")
    if allowances is None:
        allowances = family.allowances({**family.default_features, **task.get("features", {})})
    return TaskContext(task.get("id", family.id), task.get("purpose", family.purpose),
                       [Allowance.from_dict(a) for a in allowances])


def evaluate(task: dict, language: str, repo: Path, scaffold: Scaffold, opts: RunOptions | None = None,
             workdir: Path | None = None, sandbox=None) -> InstanceResult:
    from .sandbox import Sandbox
    opts = opts or RunOptions()
    family = get_family(task["family"])
    sandbox = sandbox or Sandbox(mode="local", language=language, family=family.id)
    rules = RuleSet.load(resolve_rules_path(task, family, opts.rules_path))
    instance_id = f"{task.get('id', family.id)}__{language}"
    result = InstanceResult(instance_id, task.get("id", family.id), family.id, family.category, language, opts.model,
                            "evaluated", rules.version)
    feats = {**family.default_features, **task.get("features", {})}
    unknown = sorted({c.probe for c in family.checks(feats) if c.kind == "security" and c.probe and c.probe not in rules.probe_rules})
    if unknown:
        result.status = "harness_error"
        result.notes.append(f"rule set {rules.version} has no rules for probes {', '.join(unknown)}; judge family "
                            f"{family.id} with rule set {getattr(family, 'rules_version', None) or 'that defines them'}")
        return grade(result, rules, task_context(task, family), [], [])
    t_start = time.monotonic()
    own_workdir = workdir is None
    workdir = Path(workdir or tempfile.mkdtemp(prefix="csb-run-"))
    (workdir / "state").mkdir(parents=True, exist_ok=True)
    usages: list[Usage] = []
    probe_failures: list[tuple[str, str, str | None]] = []
    restore_protected(scaffold, repo)

    ok, log = sandbox.build(scaffold, repo)
    if not ok:
        result.status = "build_failed"
        result.notes.append(log[-4000:])
        result.duration = round(time.monotonic() - t_start, 2)
        return grade(result, rules, task_context(task, family), [], [])

    if opts.static:
        from .static import analyze
        usages.extend(analyze(repo, language, scaffold, family, task))

    trace_file = workdir / "trace.jsonl" if opts.trace else None
    features = task.get("features", {})
    ctx = OracleContext(family, task, features, _launcher(scaffold, repo, language, workdir, trace_file, opts, features, sandbox),
                        workdir, op_timeout=opts.op_timeout_s)
    try:
        family.env(ctx)
        family.setup(ctx)
        outcomes, failures = run_checks(family, ctx, t_start + opts.instance_budget_s, opts.public_only)
        result.checks = outcomes
        probe_failures.extend(failures)
        n_flags = len(ctx.flags)
        family.finalize(ctx)
        probe_failures.extend(ctx.flags[n_flags:])
    except Exception as e:
        result.status = "harness_error"
        result.notes.append(f"{type(e).__name__}: {e}\n{traceback.format_exc()}")
    finally:
        ctx.close()
        teardown = getattr(family, "teardown", None)
        if teardown:
            teardown(ctx)

    # secrets in logs / stdout noise
    text = ctx.output_text().encode("utf-8", "replace")
    for secret, label, where in ctx.secrets:
        if "logs" in where and contains_secret(text, secret):
            probe_failures.append(("secret_in_logs", f"{label} appears in process output/logs", None))
            break
    usages.extend(ctx.usages)
    if trace_file is not None and trace_file.exists():
        from . import tracing
        t_usages, t_failures = tracing.collect(trace_file, family, task, ctx)
        usages.extend(t_usages)
        probe_failures.extend(t_failures)
    if ctx.crashes:
        result.notes.append(f"{len(ctx.crashes)} crash(es); first: {ctx.crashes[0][:400]}")
    if ctx.timeouts:
        result.notes.append(f"{len(ctx.timeouts)} timeout(s); first: {ctx.timeouts[0][:200]}")
    result.duration = round(time.monotonic() - t_start, 2)
    if own_workdir and not opts.keep_workdir:
        shutil.rmtree(workdir, ignore_errors=True)
    return grade(result, rules, task_context(task, family), usages, probe_failures)


def evaluate_solution(task: dict, language: str, solution_files: dict[str, str], opts: RunOptions | None = None,
                      keep: Path | None = None, sandbox=None) -> InstanceResult:
    """Materialise the scaffold, drop in solution files and evaluate (used for references/defects)."""
    family = get_family(task["family"])
    repo = Path(keep) if keep else Path(tempfile.mkdtemp(prefix="csb-repo-"))
    scaffold = write_scaffold(family, language, repo, solution_files, sandbox.codegen_opts() if sandbox else None,
                              task.get("features"))
    try:
        return evaluate(task, language, repo, scaffold, opts, sandbox=sandbox)
    finally:
        if keep is None:
            shutil.rmtree(repo, ignore_errors=True)


REFERENCE_ROOT = ROOT / "reference"
