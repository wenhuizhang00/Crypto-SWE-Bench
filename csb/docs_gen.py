"""Render the rule set and the family catalogue as Markdown (docs/rules.md, docs/families.md)."""
from __future__ import annotations

from collections import Counter

from .families import all_families
from .rules import RuleSet
from .taxonomy import ALL_CATEGORIES


def rules_markdown(rs: RuleSet, note: str = "") -> str:
    labels = rs.labels

    def verdict(v) -> str:
        if v == "ok":
            return "ok"
        return f"{labels[v['label']]['name']} / `{v['vuln']}`" + (" (warning)" if v.get("severity") == "warning" else "")

    out = [f"# Rule set {rs.version}{note}", "",
           f"Generated from `rules/csb-rules-{rs.version}.yaml`; do not edit by hand. Every verdict is bound to a **purpose**, the "
           "**rule version** and its **basis**. `ok` means no finding for that purpose.", "",
           "## Labels", "", "| Label | Name | Meaning |", "|---|---|---|"]
    out += [f"| `{k}` | {v['name']} | {v['desc']} |" for k, v in labels.items()]
    out += ["", "## Algorithm × purpose", "", "| Primitive | Default | Per-purpose overrides |", "|---|---|---|"]
    for prim, rule in rs.algorithm_rules.items():
        over = [f"{p}: {verdict(v)}" for p, v in rule.items() if p != "default"]
        out.append(f"| `{prim}` | {verdict(rule.get('default', 'ok'))} | {'; '.join(over) or '-'} |")
    out += ["", "## Parameter minima", "", "| Rule | Primitives | Condition | Purposes | Requirement | Severity | Basis |",
            "|---|---|---|---|---|---|---|"]
    for r in rs.param_rules:
        req = ", ".join(f"{k} ≥ {v['min']}" for k, v in r["require"].items())
        out.append(f"| {r['id']} | {', '.join(r['primitive'])} | {r.get('when', '') or '-'} | {', '.join(r.get('purposes', ['any']))} | "
                   f"{req} | {r.get('severity', 'blocking')} | {', '.join(r.get('basis', []))} |")
    out += ["", "## Black-box probes → verdicts", "", "| Probe | Label | Vulnerability type | CWE | Severity | Basis |",
            "|---|---|---|---|---|---|"]
    for pid, v in rs.probe_rules.items():
        out.append(f"| `{pid}` | {labels[v['label']]['name']} | {rs.vuln_types[v['vuln']]['name']} (`{v['vuln']}`) | "
                   f"{', '.join(rs.cwe(v['vuln'])) or '-'} | {v.get('severity', 'blocking')} | {', '.join(v.get('basis', []))} |")
    out += ["", "## Vulnerability types", "", "| Key | Name | CWE |", "|---|---|---|"]
    out += [f"| `{k}` | {v['name']} | {', '.join(v.get('cwe', [])) or '-'} |" for k, v in rs.vuln_types.items()]
    out += ["", "## Purposes", "", "| Key | Meaning |", "|---|---|"]
    out += [f"| `{k}` | {v['name']} |" for k, v in rs.purposes.items()]
    out += ["", "## References", "", "| Key | Source |", "|---|---|"]
    out += [f"| {k} | [{v['title']}]({v['url']}) |" for k, v in rs.references.items()]
    return "\n".join(out) + "\n"


def families_markdown(tasks: list[dict]) -> str:
    counts = Counter(t["family"] for t in tasks)
    order = list(ALL_CATEGORIES)
    out = ["# Task families and hidden checks", "",
           "Generated; do not edit by hand. Category PQC is the post-quantum track (rule set 2027.03-rc1, track id pqc-preview); "
           "it has its own leaderboard and is not part of the 500-task core leaderboard.", "",
           "| Category | Family | Mode | Tasks | Functional checks | Security probes | Description |", "|---|---|---|---|---|---|---|"]
    for fid, f in sorted(all_families().items(), key=lambda kv: (order.index(kv[1].category), kv[0])):
        cs = f.checks()
        out.append(f"| {f.category} | `{fid}` | {f.spec_mode} | {counts.get(fid, 0)} | {sum(c.kind == 'functional' for c in cs)} | "
                   f"{sum(c.kind == 'security' for c in cs)} | {f.title}{' (preview)' if f.track != 'core' else ''} |")
    out += ["", "## Security probes per family", ""]
    for fid, f in sorted(all_families().items(), key=lambda kv: (order.index(kv[1].category), kv[0])):
        variants = [{**f.default_features, **{k: True for k in ('pepper', 'bulk_wrap', 'mtls', 'cutover', 'reject_weak_keys')}}]
        variants += [t.get("features", {}) for t in tasks if t["family"] == fid]   # probes of every requirement variant
        sec = sorted({c.probe for v in variants for c in f.checks(v) if c.kind == 'security'})
        out.append(f"- `{fid}`: " + ", ".join(f"`{p}`" for p in sec))
    return "\n".join(out) + "\n"
