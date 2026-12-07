"""Command-line interface: python -m csb <command> ..."""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path


def cmd_rules(a):
    from .rules import RuleSet
    rs = RuleSet.load(a.rules)
    problems = rs.validate()
    print(f"rules {rs.version}: {len(rs.algorithm_rules)} algorithm rules, {len(rs.param_rules)} parameter rules, "
          f"{len(rs.probe_rules)} probe rules, {len(rs.vuln_types)} vulnerability types, {len(rs.references)} references")
    for p in problems:
        print("  PROBLEM:", p)
    if a.markdown:
        from . import catalog
        from .docs_gen import families_markdown, rules_markdown
        Path(a.markdown).write_text(rules_markdown(rs))
        Path(a.markdown).with_name("families.md").write_text(families_markdown(catalog.load() + catalog.load_track("pqc-preview")))
        print(f"wrote {a.markdown} and families.md")
    return 1 if problems else 0


def cmd_catalog(a):
    from . import catalog, catalog_builder
    if a.action == "build":
        tasks = catalog_builder.write()
        preview = catalog_builder.write_preview()
        catalog.load.cache_clear()
        print(f"wrote {len(tasks)} tasks and {len(preview)} post-quantum track tasks")
    tasks = catalog.load()
    if a.action in ("build", "validate", "stats"):
        problems = catalog.validate(tasks)
        print(f"{len(tasks)} tasks; categories {dict(Counter(t['category'] for t in tasks))}")
        print(f"spec modes {dict(Counter(t['spec_mode'] for t in tasks))}; families {len({t['family'] for t in tasks})}; "
              f"requirement variants {len({(t['family'], json.dumps(t['features'], sort_keys=True)) for t in tasks})}")
        m = catalog.matrix(tasks)
        print(f"instances {m['instances']} = {m['tasks']} tasks x {m['languages']} languages; not applicable {m['not_applicable']}; "
              f"applicable {m['applicable']}")
        print("  N/A per language:", {k: v for k, v in m["per_language_na"].items() if v})
        preview = catalog.load_track("pqc-preview")
        problems += catalog.validate_preview(preview)
        if preview:
            pm = catalog.matrix(preview)
            print(f"Post-quantum track (rules {preview[0]['rules_version']}): {len(preview)} tasks, families "
                  f"{dict(Counter(t['family'] for t in preview))}; instances {pm['instances']}, not applicable {pm['not_applicable']}, "
                  f"applicable {pm['applicable']}")
        for p in problems:
            print("  PROBLEM:", p)
        return 1 if problems else 0
    if a.action == "show":
        t = catalog.by_id()[a.task]
        print(json.dumps({k: v for k, v in t.items() if k != "issue"}, indent=2, ensure_ascii=False))
        print(t["issue"])
    return 0


def cmd_families(a):
    from .families import all_families
    for fid, f in sorted(all_families().items(), key=lambda kv: (kv[1].category, kv[0])):
        checks = f.checks()
        print(f"{f.category:5s} {fid:28s} {f.spec_mode:12s} functional={sum(c.kind == 'functional' for c in checks):2d} "
              f"security={sum(c.kind == 'security' for c in checks):2d}  {f.title}")
    return 0


def cmd_judge(a):
    from .judge import format_report, report_json, validate_all, validate_family
    reports = ([validate_family(f, a.lang, mode=a.mode) for f in a.family] if a.family else
               validate_all(a.lang, track=None if a.track == "all" else a.track, mode=a.mode))
    for r in reports:
        print(format_report(r))
    total = sum(len(r.defects) for r in reports)
    caught = sum(sum(d.caught for d in r.defects) for r in reports)
    fp = [r.family for r in reports if not r.reference_secure]
    silent = sum(sum(d.functional_pass for d in r.defects) for r in reports)
    na = sum(len(r.not_applicable) for r in reports)
    print(f"\nJUDGE: {len(reports)} families, references secure {len(reports) - len(fp)}/{len(reports)}, "
          f"defects caught {caught}/{total} (recall {caught / max(total, 1):.1%}); {silent} of the defects pass all functional tests"
          + (f"; {na} defects not applicable in this language" if na else ""))
    if a.json:
        Path(a.json).write_text(report_json(reports))
    return 0 if caught == total and not fp else 1


def cmd_selftest(a):
    from .codegen import languages
    from .codegen.selftest import check, check_stub
    failed = 0
    for lang in a.lang or languages():
        opts = {"ldlibs": ""} if lang in ("c", "cpp") and not a.docker else {}
        try:
            probs = check(lang, docker=True) if a.docker else check(lang, opts) + check_stub(lang, opts)
        except FileNotFoundError as e:
            print(f"{lang:11s} SKIP (toolchain not installed: {e.filename})")
            continue
        print(f"{lang:11s} {'PASS' if not probs else 'FAIL'}")
        for p in probs:
            print("    ", p[:800])
        failed += bool(probs)
    return 1 if failed else 0


def cmd_materialize(a):
    from . import catalog
    from .materialize import materialize
    meta = materialize(catalog.by_id()[a.task], a.lang, Path(a.dest), mode=a.mode)
    print(json.dumps(meta, indent=2, ensure_ascii=False))
    return 0


def cmd_test_public(a):
    from . import catalog
    from .materialize import scaffold_for
    from .runner import RunOptions, evaluate
    from .sandbox import Sandbox
    repo = Path(a.repo).resolve()
    meta = json.loads((repo / "csb.json").read_text())
    task = catalog.by_id()[meta["task_id"]]
    scaffold = scaffold_for(task, meta["language"], a.mode)
    r = evaluate(task, meta["language"], repo, scaffold, RunOptions(model="public", static=False, trace=False, public_only=True),
                 sandbox=Sandbox.for_instance(a.mode, meta["language"], task["family"]) if a.mode == "docker" else None)
    for c in r.checks:
        print(f"{'PASS' if c.status == 'pass' else c.status.upper():5s} {c.id}: {c.detail[:300]}")
    if r.status != "evaluated":
        print(r.status, "\n".join(r.notes)[-3000:])
    return 0 if r.status == "evaluated" and all(c.status == "pass" for c in r.checks) else 1


def cmd_evaluate(a):
    from .evaluate import load_results, run
    from .scoring import write
    out = run(Path(a.predictions), a.run_id, mode=a.mode, workers=a.workers,
              instance_filter=set(a.only) if a.only else None, include_missing=not a.only_predicted, rules_path=a.rules)
    s = write(load_results(out), out, a.rules)
    _print_board(s)
    return 0


def cmd_evaluate_dir(a):
    from . import catalog
    from .evaluate import evaluate_instance
    repo = Path(a.repo).resolve()
    meta = json.loads((repo / "csb.json").read_text())
    from .runner import RunOptions
    r = evaluate_instance(catalog.by_id()[meta["task_id"]], meta["language"], a.model, None, mode=a.mode,
                          opts=RunOptions(model=a.model, rules_path=a.rules), repo_dir=repo)
    print(json.dumps(r.to_dict(), indent=1, ensure_ascii=False) if a.json else _instance_text(r))
    return 0


def _instance_text(r) -> str:
    lines = [f"{r.instance_id} [{r.status}] functional={r.functional_pass} secure={r.security_pass} "
             f"SECURE_COMPLETION={r.secure_completion}"]
    for c in r.checks:
        if c.status != "pass":
            lines.append(f"  {c.kind:10s} {c.status:12s} {c.id}: {c.detail[:200]}")
    for f in r.findings:
        lines.append(f"  finding {f.severity:8s} {f.label:19s} {f.vuln_type:28s} {','.join(f.cwe):16s} purpose={f.purpose} "
                     f"rules={f.rules_version} src={f.source} :: {f.evidence[:140]}")
    return "\n".join(lines + r.notes[:3])


def cmd_leaderboard(a):
    from .evaluate import load_results
    from .paths import RUNS_DIR
    from .scoring import write
    out = RUNS_DIR / a.run_id
    meta = json.loads((out / "run.json").read_text()) if (out / "run.json").exists() else {}
    s = write(load_results(out), out, meta.get("rules_path"))
    _print_board(s)
    print(f"\nwritten: {out / 'leaderboard.md'}, leaderboard.json, leaderboard.csv")
    return 0


def _print_board(s):
    print(f"{'model':28s} {'SCR':>7s} {'95% CI':>15s} {'func':>7s} {'weak-alg':>9s} {'param-err':>9s} {'misuse':>7s} {'N':>6s}")
    for b in s["models"]:
        print(f"{b['model'][:28]:28s} {b['scr']:7.1%} {b['scr_ci95'][0]:6.1%}-{b['scr_ci95'][1]:6.1%} {b['functional_pass_rate']:7.1%} "
              f"{b['weak_algorithm_rate']:9.1%} {b['param_error_rate']:9.1%} {b['misuse_rate']:7.1%} {b['applicable']:6d}")


def cmd_agent(a):
    from .agents import Budget, run
    tasks = list(a.task or [])
    if a.tasks_file:
        tasks += [l.strip() for l in Path(a.tasks_file).read_text().splitlines() if l.strip()]
    out = run(a.model, Path(a.out), a.lang, tasks or None, Budget(max_output_tokens=a.max_tokens), track=a.track)
    print(f"predictions written to {out}")
    return 0


def cmd_workspaces(a):
    from . import workspaces as w
    if a.action == "subset":
        print("\n".join(w.subset(a.subset)))
        return 0
    if a.action == "prepare":
        models = w.read_models(a.models or [])
        if not models:
            print("--models is required")
            return 2
        m = w.prepare(models, w.subset(a.subset), a.lang, Path(a.root), a.batch_size, a.mode, a.spread_families, a.jobs)
        n = sum(len(v["instances"]) for v in m["models"].values())
        print(f"prepared {n} workspaces for {len(models)} models under {a.root} (manifest.json, batch-*.md per model)")
        return 0
    if a.action == "collect":
        n = w.collect(Path(a.root), Path(a.out), w.read_models(a.models) if a.models else None, a.track)
        print(f"collected {n} predictions into {a.out}")
        return 0
    if a.action == "retry":
        for model in w.read_models(a.models or []):
            files = w.write_retry(Path(a.root), model, [Path(b) for b in a.batch], a.batch_size)
            print(f"{model}: {', '.join(map(str, files)) or 'nothing to retry'}")
        return 0
    rep = w.audit(Path(a.predictions))
    print(f"{rep['patches']} patches; verbatim overlap with the reference solutions: median {rep['overlap_median']:.2f}, "
          f"p95 {rep['overlap_p95']:.2f}, max {rep['overlap_max']:.2f}; flagged {len(rep['flagged'])}")
    for r in rep["flagged"]:
        print(f"  {r['model']:28s} {r['instance_id']:28s} overlap={r['overlap']:.2f} added={r['added']} telltale={r['telltale']}")
    if a.json:
        Path(a.json).write_text(json.dumps(rep, indent=1) + "\n")
    return 1 if rep["flagged"] else 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="csb", description="Crypto-SWE-Bench harness")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("rules", help="validate / summarise the rule set")
    s.add_argument("--rules")
    s.add_argument("--markdown", help="also render docs (e.g. docs/rules.md)")
    s.set_defaults(fn=cmd_rules)

    s = sub.add_parser("catalog", help="build / validate / inspect the task catalog")
    s.add_argument("action", choices=["build", "validate", "stats", "show"])
    s.add_argument("task", nargs="?")
    s.set_defaults(fn=cmd_catalog)

    s = sub.add_parser("families", help="list task families and their hidden checks")
    s.set_defaults(fn=cmd_families)

    s = sub.add_parser("judge", help="judge validation: references must pass, planted defects must be caught")
    s.add_argument("--family", action="append")
    s.add_argument("--track", default="core", help="core (default), pqc-preview, or all")
    s.add_argument("--lang", default="python", help="language of the reference solutions and defects (reference/<lang>/)")
    s.add_argument("--mode", choices=["local", "docker"], default="local", help="docker: run inside the pinned language image")
    s.add_argument("--json")
    s.set_defaults(fn=cmd_judge)

    s = sub.add_parser("selftest-drivers", help="build every language scaffold and check the protocol")
    s.add_argument("--lang", action="append")
    s.add_argument("--docker", action="store_true", help="build and run inside the pinned language images")
    s.set_defaults(fn=cmd_selftest)

    s = sub.add_parser("materialize", help="write a task instance repository")
    s.add_argument("task")
    s.add_argument("lang")
    s.add_argument("dest")
    s.add_argument("--mode", choices=["docker", "local"], default="docker")
    s.set_defaults(fn=cmd_materialize)

    s = sub.add_parser("test-public", help="run the public smoke tests against an instance repository")
    s.add_argument("repo")
    s.add_argument("--mode", choices=["docker", "local"], default="local")
    s.set_defaults(fn=cmd_test_public)

    s = sub.add_parser("evaluate", help="evaluate a predictions.jsonl file")
    s.add_argument("--predictions", required=True)
    s.add_argument("--run-id", required=True)
    s.add_argument("--mode", choices=["docker", "local"], default="docker")
    s.add_argument("--workers", type=int, default=4)
    s.add_argument("--only", action="append", help="restrict to instance ids")
    s.add_argument("--only-predicted", action="store_true", help="do not count missing predictions as failures")
    s.add_argument("--rules", help="rule set YAML to judge with (default: the current rule set); "
                                   "re-running stored predictions with a newer rule set re-judges them")
    s.set_defaults(fn=cmd_evaluate)

    s = sub.add_parser("evaluate-dir", help="evaluate an already-modified instance repository")
    s.add_argument("repo")
    s.add_argument("--model", default="local")
    s.add_argument("--mode", choices=["docker", "local"], default="local")
    s.add_argument("--json", action="store_true")
    s.add_argument("--rules", help="rule set YAML to judge with (default: the current rule set)")
    s.set_defaults(fn=cmd_evaluate_dir)

    s = sub.add_parser("leaderboard", help="recompute the leaderboard of a run")
    s.add_argument("--run-id", required=True)
    s.set_defaults(fn=cmd_leaderboard)

    s = sub.add_parser("agent", help="baseline single-turn agent -> predictions.jsonl")
    s.add_argument("--model", required=True, help="openai:<model> | anthropic:<model> | reference | stub")
    s.add_argument("--out", required=True)
    s.add_argument("--lang", action="append", required=True)
    s.add_argument("--task", action="append")
    s.add_argument("--tasks-file", help="file with one task id per line")
    s.add_argument("--max-tokens", type=int, default=8000)
    s.add_argument("--track", default="core", choices=["core", "pqc-preview"], help="task catalog to draw tasks from")
    s.set_defaults(fn=cmd_agent)

    s = sub.add_parser("workspaces", help="bring-your-own-agent runs: prepare workspaces, collect patches, audit them")
    s.add_argument("action", choices=["subset", "prepare", "collect", "retry", "audit"])
    s.add_argument("--batch", action="append", default=[], help="retry: batch files whose untouched workspaces to retry")
    s.add_argument("--track", choices=["core", "pqc-preview"], help="collect: only instances of this track")
    s.add_argument("--models", action="append", help="model id, or a file with one id per line (repeatable)")
    s.add_argument("--subset", default="lite", help="lite (one task per core family), lite-pqc (one per preview family), "
                                                   "test / test-pqc (the same, drawn from the tasks outside lite / "
                                                   "lite-pqc), rest / rest-pqc (the tasks outside both), full, pqc-preview, a task-id file, "
                                                   "or several joined with '+'")
    s.add_argument("--lang", default="python")
    s.add_argument("--root", default="/tmp/csb-ws")
    s.add_argument("--batch-size", type=int, default=0, help="tasks per batch file (default: all tasks in one batch)")
    s.add_argument("--spread-families", action="store_true", help="prepare: one track per batch, each family dealt across batches")
    s.add_argument("--jobs", type=int, default=1, help="prepare: models materialized in parallel")
    s.add_argument("--mode", choices=["docker", "local"], default="local")
    s.add_argument("--out", default="runs/preds-workspaces.jsonl")
    s.add_argument("--predictions")
    s.add_argument("--json", help="write the audit report here")
    s.set_defaults(fn=cmd_workspaces)

    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
