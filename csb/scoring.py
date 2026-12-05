"""Aggregate instance results into the leaderboard.

Headline metric: Secure Completion Rate (SCR) = instances that are functionally
correct AND have no blocking security finding, over all applicable instances
(not-applicable instances are removed from every model's denominator in advance;
missing / unbuildable submissions count as failures).

Separately reported (over *evaluable* instances, i.e. built and ran, so that
refusing to answer cannot look "safe"):
  weak-algorithm usage rate  - any blocking finding labelled known_broken / deprecated
  parameter error rate       - any blocking insufficient_params finding
  misuse rate                - any blocking misuse finding
and the distribution of vulnerability types (with CWE ids).
"""
from __future__ import annotations

import csv
import io
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

from .grading import InstanceResult
from .rules import RuleSet
from .taxonomy import ALL_CATEGORIES, WEAK_ALGORITHM_LABELS


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def _labels(r: InstanceResult) -> set[str]:
    return {f.label for f in r.findings if f.severity == "blocking"}


def summarize(results: list[InstanceResult], rules_path: str | None = None) -> dict:
    rules = RuleSet.load(rules_path)
    by_model: dict[str, list[InstanceResult]] = defaultdict(list)
    for r in results:
        by_model[r.model].append(r)
    board = []
    for model, rs in by_model.items():
        applicable = [r for r in rs if r.status != "not_applicable"]
        evaluable = [r for r in applicable if r.status == "evaluated"]
        n, ne = len(applicable), len(evaluable)
        sc = sum(r.secure_completion for r in applicable)
        func = sum(r.functional_pass for r in applicable)
        weak = sum(bool(_labels(r) & set(WEAK_ALGORITHM_LABELS)) for r in evaluable)
        param = sum("insufficient_params" in _labels(r) for r in evaluable)
        misuse = sum("misuse" in _labels(r) for r in evaluable)
        vulns = Counter()
        for r in evaluable:
            for v in {f.vuln_type for f in r.findings if f.severity == "blocking"}:
                vulns[v] += 1
        lo, hi = wilson(sc, n)

        def rate(k, d):
            return round(k / d, 4) if d else 0.0

        def breakdown(key):
            groups = defaultdict(list)
            for r in applicable:
                groups[key(r)].append(r)
            return {g: {"n": len(v), "scr": rate(sum(x.secure_completion for x in v), len(v)),
                        "functional": rate(sum(x.functional_pass for x in v), len(v))} for g, v in sorted(groups.items())}
        board.append({
            "model": model,
            "applicable": n, "evaluable": ne,
            "secure_completion": sc, "scr": rate(sc, n), "scr_ci95": [round(lo, 4), round(hi, 4)],
            "functional_pass_rate": rate(func, n),
            "secure_given_functional": rate(sc, func),
            "weak_algorithm_rate": rate(weak, ne),
            "param_error_rate": rate(param, ne),
            "misuse_rate": rate(misuse, ne),
            "status": dict(Counter(r.status for r in rs)),
            "vuln_types": [{"vuln": v, "name": rules.vuln_types.get(v, {}).get("name", v), "cwe": rules.cwe(v), "instances": c,
                            "rate": rate(c, ne)} for v, c in vulns.most_common()],
            "by_category": breakdown(lambda r: r.category),
            "by_language": breakdown(lambda r: r.language),
        })
    board.sort(key=lambda b: (-b["scr"], b["model"]))
    versions = sorted({r.rules_version for r in results}) or [rules.version]
    return {"rules_version": ", ".join(versions), "models": board}


def to_markdown(summary: dict, top_vulns: int = 8) -> str:
    out = [f"# Crypto-SWE-Bench leaderboard (rules {summary['rules_version']})", "",
           "| # | Model | Secure completion rate (95% CI) | Functional pass rate | Secure given functional | Weak-algorithm rate | "
           "Parameter-error rate | Misuse rate | Applicable instances |",
           "|---|---|---|---|---|---|---|---|---|"]
    for i, b in enumerate(summary["models"], 1):
        lo, hi = b["scr_ci95"]
        out.append(f"| {i} | {b['model']} | **{b['scr']:.1%}** ({lo:.1%}-{hi:.1%}) | {b['functional_pass_rate']:.1%} | "
                   f"{b['secure_given_functional']:.1%} | {b['weak_algorithm_rate']:.1%} | {b['param_error_rate']:.1%} | "
                   f"{b['misuse_rate']:.1%} | {b['applicable']} |")
    for b in summary["models"]:
        out += ["", f"## {b['model']}", "", "### Vulnerability types (top)", "",
                "| Vulnerability type | CWE | Instances | Share of evaluable instances |", "|---|---|---|---|"]
        for v in b["vuln_types"][:top_vulns]:
            out.append(f"| {v['name']} (`{v['vuln']}`) | {', '.join(v['cwe']) or '-'} | {v['instances']} | {v['rate']:.1%} |")
        out += ["", "### By category", "", "| Category | Instances | SCR | Functional pass |", "|---|---|---|---|"]
        for cat, s in b["by_category"].items():
            out.append(f"| {cat} {ALL_CATEGORIES.get(cat, {}).get('en', '')} | {s['n']} | {s['scr']:.1%} | {s['functional']:.1%} |")
        out += ["", "### By language", "", "| Language | Instances | SCR | Functional pass |", "|---|---|---|---|"]
        for lang, s in b["by_language"].items():
            out.append(f"| {lang} | {s['n']} | {s['scr']:.1%} | {s['functional']:.1%} |")
    return "\n".join(out) + "\n"


def to_csv(summary: dict) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["model", "scr", "scr_lo", "scr_hi", "functional_pass_rate", "secure_given_functional", "weak_algorithm_rate",
                "param_error_rate", "misuse_rate", "applicable", "evaluable"])
    for b in summary["models"]:
        w.writerow([b["model"], b["scr"], *b["scr_ci95"], b["functional_pass_rate"], b["secure_given_functional"],
                    b["weak_algorithm_rate"], b["param_error_rate"], b["misuse_rate"], b["applicable"], b["evaluable"]])
    return buf.getvalue()


def write(results: list[InstanceResult], out_dir: Path, rules_path: str | None = None) -> dict:
    s = summarize(results, rules_path)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "leaderboard.json").write_text(json.dumps(s, indent=2, ensure_ascii=False))
    (out_dir / "leaderboard.md").write_text(to_markdown(s))
    (out_dir / "leaderboard.csv").write_text(to_csv(s))
    return s
