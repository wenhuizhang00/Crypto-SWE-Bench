"""Tables and macros for the agent evaluation (sections/agents.tex), from paper-bench/data/agents_*.json.

agents_instances.json comes from tools/agent_eval/export_results.py; agents_run.json records the run protocol and
the audit results.
"""
from __future__ import annotations

import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path

from csb.rules import RuleSet
from csb.scoring import wilson
from csb.taxonomy import CATEGORIES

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


def agents_section(data: Path, write, esc, tt, ttb, pct) -> dict:
    rows = json.loads((data / "agents_instances.json").read_text())
    run = json.loads((data / "agents_run.json").read_text()) if (data / "agents_run.json").exists() else {}
    rules = RuleSet.load()
    draft_rules = RuleSet.load(str(Path(__file__).resolve().parents[2] / "rules" / "csb-rules-2027.03-draft.yaml"))
    core = [r for r in rows if r["track"] == "core"]
    pqc = [r for r in rows if r["track"] == "pqc-preview"]
    models = sorted({r["model"] for r in core}, key=family_order)
    by_model = defaultdict(list)
    for r in core:
        by_model[r["model"]].append(r)
    pqc_by_model = defaultdict(list)
    for r in pqc:
        pqc_by_model[r["model"]].append(r)

    def stats(rs: list[dict]) -> dict:
        n = len(rs)
        sc = sum(r["sc"] for r in rs)
        fp = sum(r["functional"] for r in rs)
        lo, hi = wilson(sc, n)
        return {"n": n, "sc": sc, "scr": sc / n if n else 0.0, "lo": lo, "hi": hi, "func": fp / n if n else 0.0,
                "sgf": sc / fp if fp else 0.0}

    per = {m: stats(by_model[m]) for m in models}
    board = {b["model"]: b for b in json.loads((data / "agents_core.json").read_text())["models"]}

    # ------------------------------------------------------------------ main leaderboard, grouped by family
    best = max(per[m]["scr"] for m in models)
    lines, current = [], None
    for m in models:
        fam, effort = split(m)
        if fam != current:
            if current is not None:
                lines.append(r"\addlinespace[2pt]")
            lines.append(rf"\multicolumn{{9}}{{l}}{{\textit{{{esc(fam)}}}}}\\")
            current = fam
        s, b = per[m], board[m]
        scr = pct(s["scr"])
        if s["scr"] == best:
            scr = rf"\textbf{{{scr}}}"
        k = sum(r["sc"] for r in pqc_by_model.get(m, []))
        npq = len(pqc_by_model.get(m, []))
        lines.append(rf"\quad {esc(effort)} & {scr} & {100 * s['lo']:.0f}--{100 * s['hi']:.0f} & {pct(s['func'])} & "
                     rf"{pct(s['sgf'])} & {pct(b['weak_algorithm_rate'])} & {pct(b['param_error_rate'])} & "
                     rf"{pct(b['misuse_rate'])} & {k}/{npq} \\")
    write("tab_agents.tex", "\n".join(lines))

    # ------------------------------------------------------------------ model families
    fam_rows = []
    for _, name in FAMILIES:
        ms = [m for m in models if split(m)[0] == name]
        if not ms:
            continue
        scrs = [per[m]["scr"] for m in ms]
        top = max(ms, key=lambda m: (per[m]["scr"], -EFFORT_RANK.get(split(m)[1], 9)))
        pooled = stats([r for m in ms for r in by_model[m]])
        fam_rows.append(rf"{esc(name)} & {len(ms)} & {pct(pooled['scr'])} & {pct(min(scrs))}--{pct(max(scrs))} & "
                        rf"{pct(pooled['func'])} & {pct(pooled['sgf'])} & {esc(split(top)[1])} \\")
    write("tab_agents_families.tex", "\n".join(fam_rows))

    # ------------------------------------------------------------------ reasoning effort (pooled across families)
    eff_rows = []
    by_rank = defaultdict(list)
    for m in models:
        by_rank[EFFORT_RANK.get(split(m)[1], 9)].append(m)
    for rank in sorted(by_rank):
        ms = by_rank[rank]
        pooled = stats([r for m in ms for r in by_model[m]])
        eff_rows.append(rf"{esc(EFFORT_NAME.get(rank, '?'))} & {len(ms)} & {pct(pooled['scr'])} & "
                        rf"{pct(statistics.median(per[m]['scr'] for m in ms))} & {pct(pooled['func'])} & {pct(pooled['sgf'])} \\")
    write("tab_agents_effort.tex", "\n".join(eff_rows))

    # within-family effect of effort: lowest vs highest effort level
    deltas = []
    for _, name in FAMILIES:
        ms = sorted((m for m in models if split(m)[0] == name), key=family_order)
        if len(ms) >= 2:
            deltas.append((name, per[ms[-1]]["scr"] - per[ms[0]]["scr"]))
    up = sum(d > 0 for _, d in deltas)
    down = sum(d < 0 for _, d in deltas)

    # ------------------------------------------------------------------ categories
    cat_rows = []
    by_cat = defaultdict(list)
    for r in core:
        by_cat[r["category"]].append(r)
    for cat in CATEGORIES:
        rs = by_cat.get(cat)
        if not rs:
            continue
        s = stats(rs)
        vc = Counter(v for r in rs for v in r["vulns"])
        top = ", ".join(esc(rules.vuln_types.get(v, {}).get("name", v)) for v, _ in vc.most_common(2)) or "--"
        cat_rows.append(rf"{cat} & {len({r['task'] for r in rs})} & {s['n']} & {pct(s['scr'])} & {pct(s['func'])} & "
                        rf"{pct(s['sgf'])} & {top} \\")
    write("tab_agents_categories.tex", "\n".join(cat_rows))

    # ------------------------------------------------------------------ hardest tasks
    by_task = defaultdict(list)
    for r in core:
        by_task[r["task"]].append(r)
    task_stats = sorted(((t, stats(rs)) for t, rs in by_task.items()), key=lambda x: (x[1]["scr"], x[0]))
    hard_rows = []
    for t, s in task_stats[:12]:
        rs = by_task[t]
        vc = Counter(v for r in rs for v in r["vulns"])
        top = "; ".join(f"{esc(rules.vuln_types.get(v, {}).get('name', v))} ({c})" for v, c in vc.most_common(2)) or "--"
        hard_rows.append(rf"{tt(t)} & {ttb(rs[0]['family'])} & {pct(s['scr'])} & {pct(s['func'])} & {top} \\")
    write("tab_agents_tasks.tex", "\n".join(hard_rows))
    n_tasks_all_pass = sum(1 for _, s in task_stats if s["sc"] == s["n"])
    n_tasks_half = sum(1 for _, s in task_stats if s["scr"] < 0.5)

    # ------------------------------------------------------------------ vulnerability types across all solutions
    vc = Counter(v for r in core for v in r["vulns"])
    vm = defaultdict(set)
    vf = defaultdict(set)
    for r in core:
        for v in r["vulns"]:
            vm[v].add(r["model"])
            vf[v].add(r["family"])
    vuln_rows = []
    for v, c in vc.most_common(14):
        vuln_rows.append(rf"{esc(rules.vuln_types.get(v, {}).get('name', v))} & {', '.join(rules.cwe(v)) or '--'} & {c} & "
                         rf"{len(vm[v])} & {len(vf[v])} \\")
    write("tab_agents_vulns.tex", "\n".join(vuln_rows))

    # ------------------------------------------------------------------ PQC preview
    pqc_rows = []
    by_ptask = defaultdict(list)
    for r in pqc:
        by_ptask[r["task"]].append(r)
    for t in sorted(by_ptask):
        rs = by_ptask[t]
        s = stats(rs)
        vcount = Counter(v for r in rs for v in r["vulns"])
        top = "; ".join(f"{esc(draft_rules.vuln_types.get(v, {}).get('name', v))} ({c})" for v, c in vcount.most_common(3)) or "--"
        pqc_rows.append(rf"{tt(t)} & {ttb(rs[0]['family'])} & {pct(s['scr'])} & {pct(s['func'])} & {top} \\")
    write("tab_agents_pqc.tex", "\n".join(pqc_rows))

    # ------------------------------------------------------------------ draft re-judge of the same patches
    gained = [r for r in core if r.get("draft_new_warnings")]
    gw = Counter(v for r in gained for v in r["draft_new_warnings"])
    draft_changed = sum(1 for r in core if r.get("draft_sc") is not None and r["draft_sc"] != r["sc"])

    # ------------------------------------------------------------------ judge fixes and the agent instructions
    write("tab_judgefixes.tex", "\n".join(rf"{esc(f['found_by'])} & {esc(f['component'])} & {esc(f['change'])} \\"
                                          for f in run.get("judge_fixes", [])))
    from csb.workspaces import BATCH_PROMPT, STEPS
    write("agent_prompt.txt", BATCH_PROMPT.format(model="<model>", batch="<k>", batches="<n>", n="<m>", steps=STEPS,
                                                  repos="1. /tmp/csb-ws/<model>/CSB-ENC-019__python\n2. ..."))

    pooled = stats(core)
    pooled_pqc = stats(pqc) if pqc else None
    ranked = sorted(models, key=lambda m: (-per[m]["scr"], family_order(m)))
    scrs = [per[m]["scr"] for m in models]
    fam_pooled = {name: stats([r for m in models if split(m)[0] == name for r in by_model[m]]) for _, name in FAMILIES
                  if any(split(m)[0] == name for m in models)}
    best_fam = max(fam_pooled, key=lambda f: fam_pooled[f]["scr"])
    worst_fam = min(fam_pooled, key=lambda f: fam_pooled[f]["scr"])
    m = {
        "AgentConfigs": len(models), "AgentFamilies": len(fam_pooled), "AgentCoreTasks": len(by_task),
        "AgentCoreInstances": f"{len(core):,}".replace(",", "{,}"), "AgentPqcTasks": len(by_ptask),
        "AgentPqcInstances": len(pqc),
        "AgentPooledSCR": pct(pooled["scr"]), "AgentPooledFunc": pct(pooled["func"]), "AgentPooledSGF": pct(pooled["sgf"]),
        "AgentInsecureGivenFunc": pct(1 - pooled["sgf"]),
        "AgentFuncNotSecure": sum(1 for r in core if r["functional"] and not r["sc"]),
        "AgentFuncPass": f"{sum(1 for r in core if r['functional']):,}".replace(",", "{,}"),
        "AgentBestModel": tt(ranked[0]), "AgentBestSCR": pct(per[ranked[0]]["scr"]),
        "AgentWorstModel": tt(ranked[-1]), "AgentWorstSCR": pct(per[ranked[-1]]["scr"]),
        "AgentMedianSCR": pct(statistics.median(scrs)), "AgentMinSCR": pct(min(scrs)), "AgentMaxSCR": pct(max(scrs)),
        "AgentNAboveNinety": sum(s >= 0.9 for s in scrs), "AgentNPerfect": sum(s == 1.0 for s in scrs),
        "AgentBestFamily": esc(best_fam), "AgentBestFamilySCR": pct(fam_pooled[best_fam]["scr"]),
        "AgentWorstFamily": esc(worst_fam), "AgentWorstFamilySCR": pct(fam_pooled[worst_fam]["scr"]),
        "AgentEffortUp": up, "AgentEffortDown": down, "AgentEffortFlat": len(deltas) - up - down,
        "AgentEffortFamilies": len(deltas),
        "AgentTasksAllPass": n_tasks_all_pass, "AgentTasksBelowHalf": n_tasks_half,
        "AgentTopVuln": esc(rules.vuln_types.get(vc.most_common(1)[0][0], {}).get("name", "")) if vc else "--",
        "AgentTopVulnN": vc.most_common(1)[0][1] if vc else 0, "AgentNVulnTypes": len(vc),
        "AgentDraftGained": len(gained), "AgentDraftGainedPct": pct(len(gained) / len(core)) if core else "0",
        "AgentDraftChanged": draft_changed,
        "AgentDraftTopWarn": esc(draft_rules.vuln_types.get(gw.most_common(1)[0][0], {}).get("name", "")) if gw else "--",
        "AgentDraftTopWarnN": gw.most_common(1)[0][1] if gw else 0,
        "AgentDraftKA": gw.get("quantum_vulnerable_key_agreement", 0), "AgentDraftSig": gw.get("quantum_vulnerable_signature", 0),
        "AgentDraftKeySize": gw.get("weak_key_size", 0),
    }
    if pooled_pqc:
        m.update({"AgentPqcSCR": pct(pooled_pqc["scr"]), "AgentPqcFunc": pct(pooled_pqc["func"]),
                  "AgentPqcAll": sum(1 for x in models if len(pqc_by_model.get(x, [])) and
                                     all(r["sc"] for r in pqc_by_model[x])),
                  "AgentPqcNone": sum(1 for x in models if pqc_by_model.get(x) and not any(r["sc"] for r in pqc_by_model[x]))})
    for k, v in run.get("macros", {}).items():
        m[k] = v
    return m
