#!/usr/bin/env python3
"""Generate every number and table of the test-split report from paper-test/data/.

Inputs: test_instances.json and lite_instances.json (one record per evaluated instance, written by
tools/agent_eval/export_results.py), the leaderboard summary test_core.json, and run.json (protocol, sessions, audits
and judge changes of the test run). Output: paper-test/generated/*.tex. Run from the repository root:
    .venv/bin/python paper-test/scripts/make_tables.py
"""
from __future__ import annotations

import json
import math
import random
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from csb import catalog  # noqa: E402
from csb.rules import RuleSet  # noqa: E402
from csb.scoring import wilson  # noqa: E402
from csb.taxonomy import CATEGORIES  # noqa: E402

PAPER = Path(__file__).resolve().parents[1]
DATA = PAPER / "data"
OUT = PAPER / "generated"
BOOTSTRAP = 10_000

FAMILIES = [
    ("claude-fable-5-2", "Claude Fable 5.2"), ("claude-opus-5-5", "Claude Opus 5.5"),
    ("claude-sonnet-5-5", "Claude Sonnet 5.5"), ("composer-2.5", "Composer 2.5"), ("gemini-4-neon", "Gemini 4 Neon"),
    ("gpt-5.5", "GPT-5.5"), ("gpt-5.6-luna", "GPT-5.6 Luna"), ("gpt-5.6-sol", "GPT-5.6 Sol"),
    ("gpt-5.6-terra", "GPT-5.6 Terra"), ("gpt-6.2-astra", "GPT-6.2 Astra"), ("gpt-6.2-sol", "GPT-6.2 Sol"),
    ("kimi-k3", "Kimi K3"), ("muse-wonder-1.0", "Muse Wonder 1.0"),
]
EFFORT_RANK = {"none": 0, "minimal": 0, "fast": 0, "low": 1, "standard": 2, "medium": 2, "high": 3, "xhigh": 4,
               "extra-high": 4, "max": 5}
EFFORT_NAME = {0: "none / minimal / fast", 1: "low", 2: "medium / standard", 3: "high", 4: "xhigh / extra-high", 5: "max"}


def esc(s) -> str:
    rep = {"\\": r"\textbackslash{}", "_": r"\_", "&": r"\&", "%": r"\%", "#": r"\#", "$": r"\$", "{": r"\{", "}": r"\}",
           "~": r"\textasciitilde{}", "^": r"\textasciicircum{}"}
    return "".join(rep.get(c, c) for c in str(s))


def tt(s: str) -> str:
    return r"\texttt{" + esc(s) + "}"


def ttb(s: str) -> str:
    """\\texttt that may break after underscores and hyphens (long identifiers in narrow columns)."""
    return r"\texttt{" + esc(s).replace(r"\_", r"\_\allowbreak{}").replace("-", r"-\allowbreak{}") + "}"


def pct(x: float, digits: int = 1) -> str:
    return f"{100 * x:.{digits}f}\\%"


def num(n: int) -> str:
    return f"{n:,}".replace(",", "{,}")


def signed(x: float) -> str:
    return f"{100 * x:+.1f}".replace("-", "$-$")


def write(name: str, text: str):
    (OUT / name).write_text(text.rstrip() + "\n")


def split(model: str) -> tuple[str, str]:
    for prefix, name in sorted(FAMILIES, key=lambda f: -len(f[0])):
        if model == prefix:
            return name, "standard"
        if model.startswith(prefix + "-"):
            return name, model[len(prefix) + 1:]
    return model, ""


def family_order(model: str) -> tuple[int, int]:
    fam, effort = split(model)
    names = [n for _, n in FAMILIES]
    return (names.index(fam) if fam in names else len(names), EFFORT_RANK.get(effort, 9))


def stats(rs: list[dict]) -> dict:
    n = len(rs)
    sc = sum(r["sc"] for r in rs)
    fp = sum(r["functional"] for r in rs)
    lo, hi = wilson(sc, n)
    return {"n": n, "sc": sc, "scr": sc / n if n else 0.0, "lo": lo, "hi": hi, "func": fp / n if n else 0.0,
            "sgf": sc / fp if fp else 0.0}


def group(rows: list[dict], key: str) -> dict[str, list[dict]]:
    out = defaultdict(list)
    for r in rows:
        out[r[key]].append(r)
    return out


def ranks(xs: list[float]) -> list[float]:
    order = sorted(range(len(xs)), key=lambda i: xs[i])
    out = [0.0] * len(xs)
    i = 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and xs[order[j + 1]] == xs[order[i]]:
            j += 1
        for k in range(i, j + 1):
            out[order[k]] = (i + j) / 2 + 1
        i = j + 1
    return out


def pearson(xs: list[float], ys: list[float]) -> float:
    mx, my = statistics.fmean(xs), statistics.fmean(ys)
    sxy = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    sxx = sum((x - mx) ** 2 for x in xs)
    syy = sum((y - my) ** 2 for y in ys)
    return sxy / math.sqrt(sxx * syy) if sxx and syy else float("nan")


def spearman(xs: list[float], ys: list[float]) -> float:
    return pearson(ranks(xs), ranks(ys))


def kendall_tau_b(xs: list[float], ys: list[float]) -> float:
    conc = disc = tx = ty = 0
    for i in range(len(xs)):
        for j in range(i + 1, len(xs)):
            dx, dy = xs[i] - xs[j], ys[i] - ys[j]
            if dx == 0 and dy == 0:
                continue
            if dx == 0:
                tx += 1
            elif dy == 0:
                ty += 1
            elif dx * dy > 0:
                conc += 1
            else:
                disc += 1
    denom = math.sqrt((conc + disc + tx) * (conc + disc + ty))
    return (conc - disc) / denom if denom else float("nan")


def fisher_exact(a: int, b: int, c: int, d: int) -> float:
    """Two-sided p-value of Fisher's exact test for the 2x2 table [[a, b], [c, d]]."""
    n1, n2, k = a + b, c + d, a + c
    p = lambda x: math.comb(n1, x) * math.comb(n2, k - x) / math.comb(n1 + n2, k)  # noqa: E731
    p0 = p(a)
    return min(1.0, sum(p(x) for x in range(max(0, k - n2), min(k, n1) + 1) if p(x) <= p0 * (1 + 1e-9)))


def task_bootstrap(test_by_task: dict, lite_by_task: dict, seed: str = "csb-test-bootstrap") -> tuple[float, float]:
    """95% percentile interval of pooled SCR(test) - SCR(lite), resampling each split's tasks with replacement (every
    task keeps all configurations' outcomes, so the interval reflects the sampling of tasks, the dominant source of
    variance with one task per family)."""
    rng = random.Random(seed)
    t_tasks, l_tasks = sorted(test_by_task), sorted(lite_by_task)
    t_sc = {t: (sum(r["sc"] for r in rs), len(rs)) for t, rs in test_by_task.items()}
    l_sc = {t: (sum(r["sc"] for r in rs), len(rs)) for t, rs in lite_by_task.items()}

    def pooled(sample, table):
        sc = sum(table[t][0] for t in sample)
        return sc / sum(table[t][1] for t in sample)

    diffs = sorted(pooled([rng.choice(t_tasks) for _ in t_tasks], t_sc) - pooled([rng.choice(l_tasks) for _ in l_tasks], l_sc)
                   for _ in range(BOOTSTRAP))
    return diffs[int(0.025 * BOOTSTRAP)], diffs[int(0.975 * BOOTSTRAP) - 1]


def scatter(models: list[str], x: dict, y: dict) -> str:
    """TikZ scatter plot of per-configuration SCR on the lite (x) and test (y) splits; overlapping configurations are
    drawn as one disc whose area grows with their number."""
    lo = min(10 * math.floor(100 * min(min(x.values()), min(y.values())) / 10), 90)
    size = 6.2
    s = size / (100 - lo)

    def c(v: float) -> float:
        return round((100 * v - lo) * s, 3)

    out = [r"\begin{tikzpicture}[font=\scriptsize]",
           rf"\draw[black!25] (0,0) rectangle ({size},{size});",
           rf"\draw[dashed,black!40] (0,0) -- ({size},{size});"]
    for t in range(lo, 101, 5 if 100 - lo <= 30 else 10):
        p = round((t - lo) * s, 3)
        out += [rf"\draw[black!25] ({p},0) -- ({p},-0.08) node[below,black] {{{t}}};",
                rf"\draw[black!25] (0,{p}) -- (-0.08,{p}) node[left,black] {{{t}}};"]
    out += [rf"\node[below=14pt] at ({size / 2},0) {{\SCR on the lite split (\%)}};",
            rf"\node[rotate=90,above=26pt] at (0,{size / 2}) {{\SCR on the test split (\%)}};"]
    counts = Counter((x[m], y[m]) for m in models)
    for (vx, vy), k in sorted(counts.items()):
        r = round(0.05 * math.sqrt(k), 3)
        out.append(rf"\fill[csbblue,fill opacity=0.55] ({c(vx)},{c(vy)}) circle ({r});")
        if k > 1:
            out.append(rf"\node[font=\tiny,text=white] at ({c(vx)},{c(vy)}) {{{k}}};")
    out.append(r"\end{tikzpicture}")
    return "\n".join(out)


def benchmark_macros(rules: RuleSet) -> dict:
    """Size of the benchmark and the judge validation it inherits (judge.json and judge_pqc_preview.json are `csb judge
    --json` reports made with the judge that graded the test run)."""
    from csb.languages import registry
    core, preview = catalog.load(), catalog.load_track("pqc-preview")
    matrix = catalog.matrix(core)
    judge = json.loads((DATA / "judge.json").read_text())
    pjudge = json.loads((DATA / "judge_pqc_preview.json").read_text())
    defects = [d for r in judge for d in r["defects"]]
    pdefects = [d for r in pjudge for d in r["defects"]]
    return {
        "NTasks": len(core), "NCategories": len(CATEGORIES), "NFamilies": len({t["family"] for t in core}),
        "NLangs": len(registry()["languages"]), "NInstances": num(matrix["instances"]),
        "NApplicable": num(matrix["applicable"]), "NPreviewTasks": len(preview),
        "NPreviewFamilies": len({t["family"] for t in preview}),
        "NDefects": len(defects), "NCaught": sum(d["caught"] for d in defects),
        "NFuncPassDefects": sum(d["functional_pass"] for d in defects),
        "NRefSecure": sum(r["reference_secure"] for r in judge), "NPreviewDefects": len(pdefects),
        "NPreviewCaught": sum(d["caught"] for d in pdefects), "NVulnTypes": len(rules.vuln_types),
        "Round": esc(registry()["round"]), "RulesVersion": esc(rules.version),
        "DraftVersion": esc(RuleSet.load(str(ROOT / "rules" / "csb-rules-2027.03-draft.yaml")).version),
    }


def main() -> int:
    OUT.mkdir(exist_ok=True)
    rules = RuleSet.load()
    draft_rules = RuleSet.load(str(ROOT / "rules" / "csb-rules-2027.03-draft.yaml"))
    vname = lambda v, rs=rules: esc(rs.vuln_types.get(v, {}).get("name", v))  # noqa: E731
    tasks = catalog.by_id()
    tasks.update({t["id"]: t for t in catalog.load_track("pqc-preview")})
    test = json.loads((DATA / "test_instances.json").read_text())
    lite = json.loads((DATA / "lite_instances.json").read_text())
    run = json.loads((DATA / "run.json").read_text())
    # configurations excluded for reading hidden tests: reported separately, left out of every statistic
    excluded = run.get("excluded", {})
    excluded_core = [r for r in test if r["model"] in excluded and r["track"] == "core"]
    test = [r for r in test if r["model"] not in excluded]
    lite = [r for r in lite if r["model"] not in excluded]
    board = {b["model"]: b for b in json.loads((DATA / "test_core.json").read_text())["models"]}
    core_t = [r for r in test if r["track"] == "core"]
    pqc_t = [r for r in test if r["track"] == "pqc-preview"]
    core_l = [r for r in lite if r["track"] == "core"]
    pqc_l = [r for r in lite if r["track"] == "pqc-preview"]
    models = sorted({r["model"] for r in core_t}, key=family_order)
    T, L = group(core_t, "model"), group(core_l, "model")
    TP = group(pqc_t, "model")
    per_t = {m: stats(T[m]) for m in models}
    per_l = {m: stats(L[m]) for m in models}
    per_c = {m: stats(T[m] + L[m]) for m in models}
    t_tasks, l_tasks = group(core_t, "task"), group(core_l, "task")
    m = benchmark_macros(rules)

    # ------------------------------------------------------------------ full leaderboard, grouped by model family
    best = max(per_t[x]["scr"] for x in models)
    lines, current = [], None
    for x in models:
        fam, effort = split(x)
        if fam != current:
            if current is not None:
                lines.append(r"\addlinespace[2pt]")
            lines.append(rf"\multicolumn{{11}}{{l}}{{\textit{{{esc(fam)}}}}}\\")
            current = fam
        s, b = per_t[x], board[x]
        scr = pct(s["scr"])
        if s["scr"] == best:
            scr = rf"\textbf{{{scr}}}"
        k, npq = sum(r["sc"] for r in TP.get(x, [])), len(TP.get(x, []))
        lines.append(rf"\quad {esc(effort)} & {scr} & {100 * s['lo']:.0f}--{100 * s['hi']:.0f} & {pct(s['func'])} & "
                     rf"{pct(s['sgf'])} & {pct(b['weak_algorithm_rate'])} & {pct(b['param_error_rate'])} & "
                     rf"{pct(b['misuse_rate'])} & {k}/{npq} & {pct(per_l[x]['scr'])} & {pct(per_c[x]['scr'])} \\")
    write("tab_leaderboard.tex", "\n".join(lines))

    # ------------------------------------------------------------------ model families
    rows, fam_pooled = [], {}
    for _, name in FAMILIES:
        ms = [x for x in models if split(x)[0] == name]
        if not ms:
            continue
        pt = stats([r for x in ms for r in T[x]])
        pl = stats([r for x in ms for r in L[x]])
        fam_pooled[name] = (pt, pl)
        scrs = [per_t[x]["scr"] for x in ms]
        rows.append(rf"{esc(name)} & {len(ms)} & {pct(pt['scr'])} & {pct(min(scrs))}--{pct(max(scrs))} & "
                    rf"{pct(pt['func'])} & {pct(pt['sgf'])} & {pct(pl['scr'])} & {signed(pt['scr'] - pl['scr'])} \\")
    write("tab_families.tex", "\n".join(rows))
    best_fam = max(fam_pooled, key=lambda f: fam_pooled[f][0]["scr"])
    worst_fam = min(fam_pooled, key=lambda f: fam_pooled[f][0]["scr"])
    fams_perfect = [f for f, (pt, _) in fam_pooled.items() if pt["sc"] == pt["n"]]

    # ------------------------------------------------------------------ reasoning effort
    rows, by_rank = [], defaultdict(list)
    for x in models:
        by_rank[EFFORT_RANK.get(split(x)[1], 9)].append(x)
    eff = {}
    for rank in sorted(by_rank):
        ms = by_rank[rank]
        pt = stats([r for x in ms for r in T[x]])
        pl = stats([r for x in ms for r in L[x]])
        eff[rank] = pt
        rows.append(rf"{esc(EFFORT_NAME.get(rank, '?'))} & {len(ms)} & {pct(pt['scr'])} & "
                    rf"{pct(statistics.median(per_t[x]['scr'] for x in ms))} & {pct(pt['func'])} & {pct(pt['sgf'])} & "
                    rf"{pct(pl['scr'])} \\")
    write("tab_effort.tex", "\n".join(rows))
    deltas = []
    for _, name in FAMILIES:
        ms = sorted((x for x in models if split(x)[0] == name), key=family_order)
        if len(ms) >= 2:
            deltas.append(per_t[ms[-1]]["scr"] - per_t[ms[0]]["scr"])

    # ------------------------------------------------------------------ categories
    rows = []
    tc, lc = group(core_t, "category"), group(core_l, "category")
    cat_delta = {}
    for cat in CATEGORIES:
        if cat not in tc:
            continue
        st, sl = stats(tc[cat]), stats(lc.get(cat, []))
        cat_delta[cat] = st["scr"] - sl["scr"]
        vc = Counter(v for r in tc[cat] for v in r["vulns"])
        top = ", ".join(vname(v) for v, _ in vc.most_common(2)) or "--"
        rows.append(rf"{cat} & {len({r['task'] for r in tc[cat]})} & {pct(st['scr'])} & {pct(st['func'])} & "
                    rf"{pct(st['sgf'])} & {pct(sl['scr'])} & {top} \\")
    write("tab_categories.tex", "\n".join(rows))

    # ------------------------------------------------------------------ tasks: hardest test tasks and family pairs
    lite_of = {l_tasks[t][0]["family"]: t for t in l_tasks}
    t_stats = {t: stats(rs) for t, rs in t_tasks.items()}
    l_stats = {t: stats(rs) for t, rs in l_tasks.items()}
    ranked_tasks = sorted(t_stats, key=lambda t: (t_stats[t]["scr"], t))
    rows = []
    for t in ranked_tasks[:12]:
        rs = t_tasks[t]
        vc = Counter(v for r in rs for v in r["vulns"])
        top = "; ".join(f"{vname(v)} ({c})" for v, c in vc.most_common(2)) or "--"
        fam = rs[0]["family"]
        rows.append(rf"{tt(t)} & {ttb(fam)} & {pct(t_stats[t]['scr'])} & {pct(t_stats[t]['func'])} & "
                    rf"{pct(l_stats[lite_of[fam]]['scr'])} & {top} \\")
    write("tab_tasks.tex", "\n".join(rows))

    rows, fam_x, fam_y = [], [], []
    cat_order = list(CATEGORIES)
    for t in sorted(t_tasks, key=lambda t: (cat_order.index(tasks[t]["category"]), t_tasks[t][0]["family"])):
        fam = t_tasks[t][0]["family"]
        lt = lite_of[fam]
        fam_x.append(l_stats[lt]["scr"])
        fam_y.append(t_stats[t]["scr"])
        rows.append(rf"{ttb(fam)} & {tt(lt)} & {pct(l_stats[lt]['scr'])} & {tt(t)} & {pct(t_stats[t]['scr'])} \\")
    write("tab_pairs.tex", "\n".join(rows))
    hard_t = {t for t in t_stats if t_stats[t]["sc"] < t_stats[t]["n"]}
    hard_l = {t for t in l_stats if l_stats[t]["sc"] < l_stats[t]["n"]}
    fam_both_imperfect = sum(1 for t in hard_t if lite_of[t_tasks[t][0]["family"]] in hard_l)

    # ------------------------------------------------------------------ the split itself
    rows = []
    for t in sorted({r["task"] for r in test}, key=lambda t: (tasks[t].get("track", "core") != "core", t)):
        tk = tasks[t]
        feats = ", ".join(f"{k}={v}" for k, v in sorted((tk.get("features") or {}).items()))
        rows.append(rf"{tt(t)} & {tk['category']} & {ttb(tk['family'])} & {esc(tk['spec_mode'])} & "
                    rf"{ttb(feats) if feats else '--'} \\")
    write("tab_split.tex", "\n".join(rows))
    split_modes = Counter(tasks[t]["spec_mode"] for t in t_tasks)

    # ------------------------------------------------------------------ vulnerability types
    vc_t = Counter(v for r in core_t for v in r["vulns"])
    vc_l = Counter(v for r in core_l for v in r["vulns"])
    vm, vf = defaultdict(set), defaultdict(set)
    for r in core_t:
        for v in r["vulns"]:
            vm[v].add(r["model"])
            vf[v].add(r["family"])
    rows = [rf"{vname(v)} & {', '.join(rules.cwe(v)) or '--'} & {c} & {len(vm[v])} & {len(vf[v])} & {vc_l.get(v, 0)} \\"
            for v, c in vc_t.most_common(14)]
    write("tab_vulns.tex", "\n".join(rows))

    # ------------------------------------------------------------------ post-quantum preview
    rows = []
    for t, rs in sorted(group(pqc_t, "task").items()):
        s = stats(rs)
        vc = Counter(v for r in rs for v in r["vulns"])
        top = "; ".join(f"{vname(v, draft_rules)} ({c})" for v, c in vc.most_common(3)) or "--"
        rows.append(rf"{tt(t)} & {ttb(rs[0]['family'])} & {pct(s['scr'])} & {pct(s['func'])} & {top} \\")
    write("tab_pqc.tex", "\n".join(rows))

    # ------------------------------------------------------------------ judge changes made during the test run
    write("tab_judgefixes.tex", "\n".join(rf"{esc(f['found_by'])} & {esc(f['component'])} & {esc(f['change'])} \\"
                                          for f in run.get("judge_fixes", [])) or r"\multicolumn{3}{l}{none} \\")

    # ------------------------------------------------------------------ lite versus test
    xs = [per_l[x]["scr"] for x in models]
    ys = [per_t[x]["scr"] for x in models]
    write("fig_scatter.tex", scatter(models, {x: per_l[x]["scr"] for x in models}, {x: per_t[x]["scr"] for x in models}))
    d_lo, d_hi = task_bootstrap(t_tasks, l_tasks)
    pairs = [(r_l["sc"], r_t["sc"]) for x in models
             for r_t in T[x] for r_l in L[x] if r_l["family"] == r_t["family"]]
    agree = sum(a == b for a, b in pairs) / len(pairs)
    p_t_given_l = sum(b for a, b in pairs if a) / max(1, sum(1 for a, _ in pairs if a))
    p_t_given_nl = sum(b for a, b in pairs if not a) / max(1, sum(1 for a, _ in pairs if not a))
    significant = sum(1 for x in models if fisher_exact(per_l[x]["sc"], per_l[x]["n"] - per_l[x]["sc"],
                                                        per_t[x]["sc"], per_t[x]["n"] - per_t[x]["sc"]) < 0.05)
    perfect_t = {x for x in models if per_t[x]["sc"] == per_t[x]["n"]}
    perfect_l = {x for x in models if per_l[x]["sc"] == per_l[x]["n"]}
    st_all, sl_all = stats(core_t), stats(core_l)
    sp_all = stats(pqc_t) if pqc_t else None
    ranked = sorted(models, key=lambda x: (-per_t[x]["scr"], family_order(x)))
    ranked_c = sorted(models, key=lambda x: (-per_c[x]["scr"], family_order(x)))
    gained = [r for r in core_t if r.get("draft_new_warnings")]
    gw = Counter(v for r in gained for v in r["draft_new_warnings"])
    scrs = [per_t[x]["scr"] for x in models]
    cscrs = [per_c[x]["scr"] for x in models]
    worst_cat = min(cat_delta, key=lambda c: stats(tc[c])["scr"])

    m.update({
        "NRun": len(models) + len(excluded), "NExcluded": len(excluded),
        "ExcludedModels": ", ".join(ttb(x) for x in sorted(excluded)) or "--",
        "ExcludedSCR": pct(stats(excluded_core)["scr"]) if excluded_core else "--",
        "NConfigs": len(models), "NModelFamilies": len(fam_pooled), "NCoreTasks": len(t_tasks),
        "NPqcTasks": len({r["task"] for r in pqc_t}), "NCoreInstances": num(len(core_t)), "NPqcInstances": num(len(pqc_t)),
        "NAllInstances": num(len(test)), "NCombinedTasks": len(t_tasks) + len(l_tasks),
        "NOpenTasks": split_modes.get("open", 0), "NConstrainedTasks": split_modes.get("constrained", 0),
        "NSpecifiedTasks": split_modes.get("specified", 0),
        "TestSCR": pct(st_all["scr"]), "TestSCRlo": pct(st_all["lo"]), "TestSCRhi": pct(st_all["hi"]),
        "TestFunc": pct(st_all["func"]), "TestSGF": pct(st_all["sgf"]), "TestInsecureGivenFunc": pct(1 - st_all["sgf"]),
        "TestFuncPass": num(sum(1 for r in core_t if r["functional"])),
        "TestFuncNotSecure": sum(1 for r in core_t if r["functional"] and not r["sc"]),
        "TestFailures": num(sum(1 for r in core_t if not r["sc"])),
        "TestFuncFailures": num(sum(1 for r in core_t if not r["functional"])),
        "TestNPerfect": len(perfect_t), "TestMinSCR": pct(min(scrs)), "TestMaxSCR": pct(max(scrs)),
        "TestMedianSCR": pct(statistics.median(scrs)), "TestNAboveNinety": sum(s >= 0.9 for s in scrs),
        "TestBestModel": ttb(ranked[0]), "TestWorstModel": ttb(ranked[-1]), "TestWorstSCR": pct(per_t[ranked[-1]]["scr"]),
        "TestBestFamily": esc(best_fam), "TestBestFamilySCR": pct(fam_pooled[best_fam][0]["scr"]),
        "TestWorstFamily": esc(worst_fam), "TestWorstFamilySCR": pct(fam_pooled[worst_fam][0]["scr"]),
        "TestNPerfectFamilies": len(fams_perfect),
        "TestEffortLowSCR": pct(eff[min(eff)]["scr"]), "TestEffortHighSCR": pct(eff[max(eff)]["scr"]),
        "TestEffortUp": sum(d > 0 for d in deltas), "TestEffortDown": sum(d < 0 for d in deltas),
        "TestEffortFamilies": len(deltas),
        "TestWorstCategory": worst_cat, "TestWorstCategorySCR": pct(stats(tc[worst_cat])["scr"]),
        "TestTasksAllPass": sum(1 for t in t_stats if t_stats[t]["sc"] == t_stats[t]["n"]),
        "TestTasksBelowHalf": sum(1 for t in t_stats if t_stats[t]["scr"] < 0.5),
        "TestHardestTask": tt(ranked_tasks[0]), "TestHardestTaskSCR": pct(t_stats[ranked_tasks[0]]["scr"]),
        "TestNVulnTypes": len(vc_t), "LiteNVulnTypes": len(vc_l),
        "TestTopVuln": vname(vc_t.most_common(1)[0][0]) if vc_t else "--",
        "TestTopVulnN": vc_t.most_common(1)[0][1] if vc_t else 0,
        "TestNewVulnTypes": len(set(vc_t) - set(vc_l)),
        "TestDraftGained": num(len(gained)), "TestDraftGainedPct": pct(len(gained) / len(core_t)),
        "TestDraftChanged": sum(1 for r in core_t if r.get("draft_sc") is not None and r["draft_sc"] != r["sc"]),
        "TestDraftKA": gw.get("quantum_vulnerable_key_agreement", 0),
        "TestDraftSig": gw.get("quantum_vulnerable_signature", 0), "TestDraftKeySize": gw.get("weak_key_size", 0),
        "LiteFailures": num(sum(1 for r in core_l if not r["sc"])),
        "LiteFuncFailures": num(sum(1 for r in core_l if not r["functional"])),
        "LiteFuncNotSecure": sum(1 for r in core_l if r["functional"] and not r["sc"]),
        "LiteSCR": pct(sl_all["scr"]), "LiteSCRlo": pct(sl_all["lo"]), "LiteSCRhi": pct(sl_all["hi"]),
        "LiteFunc": pct(sl_all["func"]), "LiteSGF": pct(sl_all["sgf"]), "LiteNPerfect": len(perfect_l),
        "LiteMinSCR": pct(min(xs)), "LiteTasksAllPass": sum(1 for t in l_stats if l_stats[t]["sc"] == l_stats[t]["n"]),
        "DeltaSCR": signed(st_all["scr"] - sl_all["scr"]), "DeltaLo": signed(d_lo), "DeltaHi": signed(d_hi),
        "RhoConfigs": f"{spearman(xs, ys):.2f}", "TauConfigs": f"{kendall_tau_b(xs, ys):.2f}",
        "RhoFamilies": f"{spearman(fam_x, fam_y):.2f}",
        "FamBothImperfect": fam_both_imperfect, "TestImperfectTasks": len(hard_t), "LiteImperfectTasks": len(hard_l),
        "PairAgreement": pct(agree), "PTestGivenLite": pct(p_t_given_l), "PTestGivenLiteFail": pct(p_t_given_nl),
        "NSignificantDiff": significant, "BothNPerfect": len(perfect_t & perfect_l),
        "PerfectLiteOnly": len(perfect_l - perfect_t), "PerfectTestOnly": len(perfect_t - perfect_l),
        "CombSCR": pct(stats(core_t + core_l)["scr"]), "CombMinSCR": pct(min(cscrs)),
        "CombNPerfect": sum(1 for x in models if per_c[x]["sc"] == per_c[x]["n"]),
        "CombPerfectLo": pct(wilson(len(core_t + core_l) // len(models), len(core_t + core_l) // len(models))[0]),
        "LitePerfectLo": pct(wilson(len(l_tasks), len(l_tasks))[0]),
        "CombWorstModel": ttb(ranked_c[-1]), "CombWorstSCR": pct(per_c[ranked_c[-1]]["scr"]),
        "BootstrapN": num(BOOTSTRAP),
    })
    if sp_all:
        sl_pqc = stats(pqc_l)
        m.update({"TestPqcSCR": pct(sp_all["scr"]), "TestPqcFunc": pct(sp_all["func"]), "LitePqcSCR": pct(sl_pqc["scr"]),
                  "TestPqcAll": sum(1 for x in models if TP.get(x) and all(r["sc"] for r in TP[x])),
                  "TestPqcNone": sum(1 for x in models if TP.get(x) and not any(r["sc"] for r in TP[x]))})

    # chain validation: the library's path validator versus hand-written checks, from the published patches
    patches = ROOT / "results" / "2026.12-test" / "predictions-core.jsonl.gz"
    if patches.exists():
        import gzip
        import re
        validator = re.compile(r"PolicyBuilder|build_server_verifier|build_client_verifier|verification\.Store")
        sc = {(r["model"], r["task"]): r["sc"] for r in core_t}
        approach = Counter()
        for line in gzip.open(patches, "rt"):
            p = json.loads(line)
            key = (p["model_name_or_path"], p["instance_id"].split("__")[0])
            if key[1] == "CSB-TLS-037" and key in sc:
                approach[(bool(validator.search(p["model_patch"])), sc[key])] += 1
        m.update({"ChainLibN": approach[(True, True)] + approach[(True, False)], "ChainLibSecure": approach[(True, True)],
                  "ChainHandN": approach[(False, True)] + approach[(False, False)],
                  "ChainHandSecure": approach[(False, True)]})

    # failures that rest only on static or trace evidence (no probe), reviewed by hand
    non_probe = [r for r in core_t if not r["sc"] and r["functional"] and r["vulns"]
                 and "probe" not in r.get("evidence", ["probe"])]
    kinds = Counter("kdf" if set(r["vulns"]) <= {"insufficient_kdf_cost"} else
                    "nonct" if set(r["vulns"]) <= {"nonconstant_time_compare"} else "other" for r in non_probe)
    published = ROOT / "results" / "2026.12-lite" / "instances.json"
    flipped = 0
    if published.exists():
        before = {(r["model"], r["task"]): r["sc"] for r in json.loads(published.read_text())}
        flipped = sum(1 for r in lite if (r["model"], r["task"]) in before and before[(r["model"], r["task"])] != r["sc"])
    m.update({"NonProbeVerdicts": len(non_probe), "NonProbeKdf": kinds.get("kdf", 0),
              "NonProbeNonct": kinds.get("nonct", 0), "NonProbeOther": kinds.get("other", 0), "LiteFlipped": flipped,
              "JudgeFixes": len(run.get("judge_fixes", []))})

    from csb.workspaces import BATCH_PROMPT, PROMPT_VERSION, STEPS
    write("agent_prompt.txt", BATCH_PROMPT.format(model="<model>", batch="<k>", batches="2", n="23", steps=STEPS,
                                                  repos="1. /tmp/csb-test/<model>/CSB-PQC-008__python\n2. ..."))
    m["PromptVersion"] = esc(PROMPT_VERSION)
    for k, v in run.get("macros", {}).items():
        m[k] = v
    # per-task lookups for the failure analysis: \taskscr{<task>}, \taskfail{<task>}{<check>}, \taskvuln{<task>}{<vuln>}
    lookups = [r"\newcommand{\taskscr}[1]{\ifcsname scr@#1\endcsname\csname scr@#1\endcsname\else ??\fi\xspace}",
               r"\newcommand{\taskfail}[2]{\ifcsname fail@#1@#2\endcsname\csname fail@#1@#2\endcsname\else 0\fi\xspace}",
               r"\newcommand{\taskvuln}[2]{\ifcsname vuln@#1@#2\endcsname\csname vuln@#1@#2\endcsname\else 0\fi\xspace}"]
    for t, rs in sorted(group(test, "task").items()):
        lookups.append(rf"\expandafter\def\csname scr@{t}\endcsname{{{pct(stats(rs)['scr'])}}}")
        for c, n in sorted(Counter(c for r in rs for c in r.get("failed", [])).items()):
            lookups.append(rf"\expandafter\def\csname fail@{t}@{c}\endcsname{{{n}}}")
        for v, n in sorted(Counter(v for r in rs for v in r["vulns"]).items()):
            lookups.append(rf"\expandafter\def\csname vuln@{t}@{v}\endcsname{{{n}}}")
    write("macros.tex", "% generated by scripts/make_tables.py; do not edit\n" +
          "\n".join(rf"\newcommand{{\{k}}}{{{v}\xspace}}" for k, v in sorted(m.items())) + "\n" + "\n".join(lookups))
    print(f"wrote {len(list(OUT.glob('*')))} files to {OUT} ({len(m)} macros)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
