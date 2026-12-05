#!/usr/bin/env python3
"""Generate every number and data table used by the paper from the repository.

Inputs: tasks/catalog.jsonl, rules/*.yaml, languages/languages.yaml, the family
registry (csb.families), and paper/data/*.json (judge validation, leaderboards,
measured timings). Output: paper/generated/*.tex. Run from the repository root:
    .venv/bin/python paper/scripts/make_tables.py
"""
from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from csb import catalog  # noqa: E402
from csb.families import all_families  # noqa: E402
from csb.languages import registry  # noqa: E402
from csb.rules import RuleSet  # noqa: E402
from csb.taxonomy import CATEGORIES  # noqa: E402

DATA = ROOT / "paper" / "data"
OUT = ROOT / "paper" / "generated"
CAT_ORDER = list(CATEGORIES)
ALL_FEATURES_ON = {"pepper": True, "bulk_wrap": True, "mtls": True, "cutover": True, "reject_weak_keys": True,
                   "lazy": True, "keep_legacy": True, "mode": "pinning"}


def esc(s: str) -> str:
    rep = {"\\": r"\textbackslash{}", "_": r"\_", "&": r"\&", "%": r"\%", "#": r"\#", "$": r"\$", "{": r"\{", "}": r"\}",
           "~": r"\textasciitilde{}", "^": r"\textasciicircum{}"}
    return "".join(rep.get(c, c) for c in str(s))


def tt(s: str) -> str:
    return r"\texttt{" + esc(s) + "}"


def pct(x: float, digits: int = 1) -> str:
    return f"{100 * x:.{digits}f}\\%"


def write(name: str, text: str):
    (OUT / name).write_text(text.rstrip() + "\n")
    print("wrote", name)


def family_checks(fam):
    feats = {**fam.default_features, **{k: v for k, v in ALL_FEATURES_ON.items() if k in fam.default_features or k in
                                        ("pepper", "bulk_wrap", "mtls", "cutover", "reject_weak_keys")}}
    if fam.id in ("tls_client", "leg_tls_hardening"):
        feats["mode"] = "pinning"
    checks = fam.checks(feats)
    if fam.id in ("tls_client", "leg_tls_hardening"):
        checks += [c for c in fam.checks({**fam.default_features, "mode": "mtls"}) if c.id not in {x.id for x in checks}]
    return checks


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    tasks = catalog.load()
    fams = all_families()
    rules = RuleSet.load()
    reg = registry()
    judge = json.load(open(DATA / "judge.json"))
    env = json.load(open(DATA / "environment.json"))
    ref_full = json.load(open(DATA / "leaderboard_ref_full_python.json"))["models"][0]
    smoke = json.load(open(DATA / "leaderboard_smoke_local.json"))["models"]
    docker_smoke = json.load(open(DATA / "leaderboard_smoke_docker.json"))["models"]
    matrix = catalog.matrix(tasks)

    by_family_tasks = Counter(t["family"] for t in tasks)
    spec = Counter(t["spec_mode"] for t in tasks)
    variants = {(t["family"], json.dumps(t["features"], sort_keys=True)) for t in tasks}
    domains = {t["domain"] for t in tasks}

    checks = {fid: family_checks(f) for fid, f in fams.items()}
    n_func = sum(sum(c.kind == "functional" for c in cs) for cs in checks.values())
    n_sec = sum(sum(c.kind == "security" for c in cs) for cs in checks.values())
    probe_ids = {c.probe for cs in checks.values() for c in cs if c.kind == "security"}

    jd = {r["family"]: r for r in judge}
    defects = [d for r in judge for d in r["defects"]]
    caught = sum(d["caught"] for d in defects)
    func_pass = sum(d["functional_pass"] for d in defects)
    refs_secure = sum(r["reference_secure"] for r in judge)
    legacy = [r for r in judge if r.get("legacy_start_secure") is not None]
    vulns_covered = {v for d in defects for v in d["blocking_vulns"]}

    # detection layers per defect (sources of its blocking findings)
    def layers(d):
        out = set()
        for s in d["detected_by"]:
            if s.startswith("probe:") or s == "runtime:probe":
                out.add("B")
            elif s == "static":
                out.add("S")
            elif s == "runtime:trace":
                out.add("T")
        return frozenset(out)
    combos = Counter()
    layer_counts = Counter()
    for d in defects:
        ls = layers(d)
        if not ls:
            combos["F"] += 1
            continue
        combos[ls] += 1
        for l in ls:
            layer_counts[l] += 1
    static_or_trace = sum(1 for d in defects if layers(d) & {"S", "T"})
    no_blackbox = sum(1 for d in defects if layers(d) and "B" not in layers(d))
    blackbox_only = combos[frozenset({"B"})]

    # ------------------------------------------------------------------ macros
    m = {
        "NTasks": len(tasks), "NCategories": len(CATEGORIES), "NFamilies": len(fams), "NVariants": len(variants),
        "NDomains": len(domains), "NLangs": len(reg["languages"]), "NInstances": f"{matrix['instances']:,}".replace(",", "{,}"),
        "NApplicable": f"{matrix['applicable']:,}".replace(",", "{,}"), "NNA": matrix["not_applicable"],
        "NOpen": spec["open"], "NConstrained": spec["constrained"], "NSpecified": spec["specified"],
        "RulesVersion": rules.version, "NAlgRules": len(rules.algorithm_rules), "NParamRules": len(rules.param_rules),
        "NProbeRules": len(rules.probe_rules), "NVulnTypes": len(rules.vuln_types), "NRefs": len(rules.references),
        "NFunctionalChecks": n_func, "NSecurityChecks": n_sec, "NProbeIds": len(probe_ids),
        "NDefects": len(defects), "NCaught": caught, "Recall": pct(caught / len(defects)), "NRefSecure": refs_secure,
        "NFuncPassDefects": func_pass, "PctFuncPassDefects": pct(func_pass / len(defects)),
        "NFuncFailDefects": len(defects) - func_pass,
        "NLegacyStarts": len(legacy), "NLegacyStartsInsecure": sum(not r["legacy_start_secure"] for r in legacy),
        "NVulnCovered": len(vulns_covered),
        "NBlackbox": layer_counts["B"], "NStatic": layer_counts["S"], "NTrace": layer_counts["T"],
        "PctBlackbox": pct(layer_counts["B"] / len(defects)), "PctStatic": pct(layer_counts["S"] / len(defects)),
        "PctTrace": pct(layer_counts["T"] / len(defects)),
        "NBlackboxOnly": blackbox_only, "PctBlackboxOnly": pct(blackbox_only / len(defects)),
        "NStaticOrTrace": static_or_trace, "PctStaticOrTrace": pct(static_or_trace / len(defects)),
        "NNoBlackbox": no_blackbox, "NFunctionalOnly": combos["F"],
        "RefFullN": ref_full["applicable"], "RefFullSecure": ref_full["secure_completion"], "RefFullSCR": pct(ref_full["scr"]),
        "RefFullLo": pct(ref_full["scr_ci95"][0]), "RefFullHi": pct(ref_full["scr_ci95"][1]),
        "NDriversLocal": len(env["driver_selftests"]["local"]),
        "NDriversDocker": len(set(env["driver_selftests"]["docker"]) - set(env["driver_selftests"]["local"])),
        "NImagesBuilt": len(env["images_built"]), "NUnitTests": env["tests"]["unit_tests"],
        "NStaticFixtures": env["tests"]["static_fixtures"],
        "JudgeWall": env["timings_s"]["judge_validation_wall"], "JudgeEvals": env["timings_s"]["judge_validation_evaluations"],
        "RefWall": env["timings_s"]["reference_full_catalog_wall"], "RefWorkers": env["timings_s"]["reference_full_catalog_workers"],
        "DockerWall": env["timings_s"]["docker_smoke_wall"], "DockerEvals": env["timings_s"]["docker_smoke_evaluations"],
        "RefSecPerInstance": round(env["timings_s"]["reference_full_catalog_wall"] * env["timings_s"]["reference_full_catalog_workers"]
                                   / ref_full["applicable"], 1),
        "NSmokeTasks": smoke[0]["applicable"], "NDockerTasks": docker_smoke[0]["applicable"],
        "DockerRefSCR": pct(next(b for b in docker_smoke if b["model"] == "reference")["scr"]),
        "DockerPlantedSCR": pct(next(b for b in docker_smoke if b["model"] == "demo-planted-defects")["scr"]),
        "DockerPlantedFunc": pct(next(b for b in docker_smoke if b["model"] == "demo-planted-defects")["functional_pass_rate"]),
        "SmokePlantedFunc": pct(next(b for b in smoke if b["model"] == "demo-planted-defects")["functional_pass_rate"]),
        "MachineCPU": env["machine"]["cpu"], "MachineCores": env["machine"]["cores"], "MachineMem": env["machine"]["memory_gb"],
        "Round": reg["round"],
    }
    write("macros.tex", "% generated by paper/scripts/make_tables.py -- do not edit\n" +
          "\n".join(f"\\newcommand{{\\{k}}}{{{v}\\xspace}}" for k, v in m.items()))

    # ------------------------------------------------------------------ categories
    rows = []
    for cat in CAT_ORDER:
        fs = sorted([fid for fid in fams if fams[fid].category == cat], key=lambda f: -by_family_tasks[f])
        nt = sum(by_family_tasks[f] for f in fs)
        fam_txt = ", ".join(f"{tt(f)}~({by_family_tasks[f]})" for f in fs)
        modes = Counter(fams[f].spec_mode for f in fs for _ in range(by_family_tasks[f]))
        rows.append(f"{cat} & {esc(CATEGORIES[cat]['en'])} & {nt} & {len(fs)} & "
                    f"{sum(sum(c.kind == 'security' for c in checks[f]) for f in fs)} & \\scriptsize {fam_txt} \\\\")
    write("tab_categories.tex", "\n".join(rows))

    # ------------------------------------------------------------------ families (appendix)
    rows = []
    for fid in sorted(fams, key=lambda f: (CAT_ORDER.index(fams[f].category), f)):
        f = fams[fid]
        r = jd.get(fid, {"defects": []})
        nd = len(r["defects"])
        rows.append(f"{tt(fid)} & {f.category} & {f.spec_mode} & {by_family_tasks[fid]} & "
                    f"{sum(c.kind == 'functional' for c in checks[fid])} & {sum(c.kind == 'security' for c in checks[fid])} & "
                    f"{nd} & {sum(d['caught'] for d in r['defects'])} \\\\")
    write("tab_families.tex", "\n".join(rows))

    # ------------------------------------------------------------------ judge by category
    rows = []
    tot = [0, 0, 0, 0]
    for cat in CAT_ORDER:
        rs = [r for r in judge if fams[r["family"]].category == cat]
        ds = [d for r in rs for d in r["defects"]]
        c = sum(d["caught"] for d in ds)
        fp = sum(d["functional_pass"] for d in ds)
        tot = [tot[0] + len(rs), tot[1] + len(ds), tot[2] + c, tot[3] + fp]
        rows.append(f"{cat} & {len(rs)} & {sum(r['reference_secure'] for r in rs)}/{len(rs)} & {len(ds)} & {c} & "
                    f"{pct(c / len(ds)) if ds else '--'} & {fp} ({pct(fp / len(ds), 0) if ds else '--'}) \\\\")
    rows.append("\\midrule")
    rows.append(f"Total & {tot[0]} & {refs_secure}/{tot[0]} & {tot[1]} & {tot[2]} & {pct(tot[2] / tot[1])} & {tot[3]} ({pct(tot[3] / tot[1], 0)}) \\\\")
    write("tab_judge.tex", "\n".join(rows))

    # ------------------------------------------------------------------ detection layers (TikZ bars)
    labels = [("B", "Black-box probes only"), ("BST", "Probes + static + tracing"), ("BT", "Probes + tracing"),
              ("BS", "Probes + static"), ("S", "Static only"), ("ST", "Static + tracing"), ("T", "Tracing only"),
              ("F", "Functional tests only")]
    bars = []
    maxv = max(combos.values())
    y = 0
    for key, text in labels:
        v = combos["F"] if key == "F" else combos[frozenset(key)]
        if v == 0 and key == "T":
            continue
        w = 9.0 * v / maxv
        color = "csbblue" if "B" in key else ("csbgray" if key == "F" else "csborange")
        bars.append(f"\\fill[{color}] (0,{-y * 0.55:.2f}) rectangle ({w:.3f},{-y * 0.55 - 0.38:.2f});")
        bars.append(f"\\node[anchor=east,font=\\footnotesize] at (-0.1,{-y * 0.55 - 0.19:.2f}) {{{text}}};")
        bars.append(f"\\node[anchor=west,font=\\footnotesize] at ({w + 0.08:.3f},{-y * 0.55 - 0.19:.2f}) {{{v}}};")
        y += 1
    write("fig_layers.tex", "\\begin{tikzpicture}\n" + "\n".join(bars) + "\n\\end{tikzpicture}")

    # ------------------------------------------------------------------ N/A matrix
    caps = {lang: [k for k, v in meta.get("capabilities", {}).items() if not v] for lang, meta in reg["languages"].items()}
    rows = []
    for lang, n in sorted(matrix["per_language_na"].items(), key=lambda kv: -kv[1]):
        if n:
            fams_na = sorted({next(t for t in tasks if t["id"] == tid)["family"] for tid, _ in matrix["detail"][lang]})
            rows.append(f"{esc(reg['languages'][lang]['name'])} & {n} & {', '.join(tt(c) for c in caps[lang])} & "
                        f"{', '.join(tt(f) for f in fams_na)} \\\\")
    write("tab_na.tex", "\n".join(rows))

    # ------------------------------------------------------------------ languages (appendix)
    rows = []
    for lang, meta in reg["languages"].items():
        deps = ", ".join(f"{k} {v}" for k, v in list(meta.get("deps", {}).items())[:4])
        more = len(meta.get("deps", {})) - 4
        if more > 0:
            deps += f", +{more}"
        rows.append(f"{esc(meta['name'])} & {esc(meta['toolchain'])} & {{\\scriptsize {esc(deps) or 'standard library'}}} \\\\")
    write("tab_languages.tex", "\n".join(rows))

    # ------------------------------------------------------------------ parameter rules
    rows = []
    for r in rules.param_rules:
        if r.get("severity") == "warning":
            continue
        when = ", ".join(f"{k}={'/'.join(map(str, v)) if isinstance(v, list) else v}" for k, v in r.get("when", {}).items())
        req = "; ".join(f"{tt(k)} $\\geq$ {v['min']:,}".replace(",", "{,}") for k, v in r["require"].items())
        prims = f"{', '.join(tt(p) for p in r['primitive'][:3])}{', ...' if len(r['primitive']) > 3 else ''}"
        if when:
            prims += " (" + esc(when).replace("/", "/\\allowbreak{}") + ")"
        rows.append(f"{prims} & {esc(', '.join(r.get('purposes', ['any'])))} & {req} & "
                    f"{esc(', '.join(r.get('basis', [])))} \\\\")
    write("tab_params.tex", "\n".join(rows))

    # ------------------------------------------------------------------ demo leaderboards
    def board_rows(models):
        out = []
        for b in models:
            lo, hi = b["scr_ci95"]
            out.append(f"{tt(b['model'])} & {b['applicable']} & {pct(b['scr'])} [{pct(lo)}, {pct(hi)}] & {pct(b['functional_pass_rate'])} & "
                       f"{pct(b['weak_algorithm_rate'])} & {pct(b['param_error_rate'])} & {pct(b['misuse_rate'])} \\\\")
        return "\n".join(out)
    write("tab_demo.tex", board_rows(smoke))
    write("tab_demo_docker.tex", board_rows(docker_smoke))
    planted = next(b for b in smoke if b["model"] == "demo-planted-defects")
    rows = [f"{tt(v['vuln'])} & {', '.join(v['cwe']) or '--'} & {v['instances']} \\\\" for v in planted["vuln_types"][:10]]
    write("tab_demo_vulns.tex", "\n".join(rows))

    # ------------------------------------------------------------------ defects (appendix)
    lines = []
    for r in sorted(judge, key=lambda r: (CAT_ORDER.index(fams[r["family"]].category), r["family"])):
        items = []
        for d in r["defects"]:
            mark = "" if d["functional_pass"] else "$^{\\dagger}$"
            items.append(f"{tt(d['defect'])}{mark}")
        lines.append(f"{tt(r['family'])} & {', '.join(items)} \\\\")
    write("tab_defects.tex", "\n".join(lines))

    # vulnerability-type coverage of planted defects
    vc = Counter(v for d in defects for v in d["blocking_vulns"])
    rows = [f"{tt(v)} & {', '.join(rules.cwe(v)) or '--'} & {c} \\\\" for v, c in vc.most_common(14)]
    write("tab_vuln_coverage.tex", "\n".join(rows))


if __name__ == "__main__":
    main()
