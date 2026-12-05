"""Render the rule set and the family catalogue as Markdown (docs/rules.md, docs/families.md)."""
from __future__ import annotations

from collections import Counter

from .families import all_families
from .rules import RuleSet
from .taxonomy import CATEGORIES


def rules_markdown(rs: RuleSet) -> str:
    L = rs.labels
    out = [f"# 判定规则 {rs.version}（自动生成，勿手改；源文件 `rules/csb-rules-{rs.version}.yaml`）", "",
           "每条判定都绑定 **用途（purpose）**、**规则版本** 与 **依据（basis）**。`ok` 表示该用途下不构成问题。", "",
           "## 标签", "", "| 标签 | 中文 | 含义 |", "|---|---|---|"]
    out += [f"| `{k}` | {v['zh']} | {v['desc']} |" for k, v in L.items()]
    out += ["", "## 算法 × 用途", "", "| 原语 | 默认 | 按用途覆盖 |", "|---|---|---|"]
    for prim, rule in rs.algorithm_rules.items():
        d = rule.get("default", "ok")
        dtxt = "ok" if d == "ok" else f"{L[d['label']]['zh']} / `{d['vuln']}`" + (" (警告)" if d.get("severity") == "warning" else "")
        over = []
        for p, v in rule.items():
            if p == "default":
                continue
            over.append(f"{p}: " + ("ok" if v == "ok" else f"{L[v['label']]['zh']}/`{v['vuln']}`"))
        out.append(f"| `{prim}` | {dtxt} | {'; '.join(over) or '-'} |")
    out += ["", "## 参数下限", "", "| 规则 | 原语 | 条件 | 用途 | 要求 | 严重度 | 依据 |", "|---|---|---|---|---|---|---|"]
    for r in rs.param_rules:
        req = ", ".join(f"{k} ≥ {v['min']}" for k, v in r["require"].items())
        out.append(f"| {r['id']} | {', '.join(r['primitive'])} | {r.get('when', '') or '-'} | {', '.join(r.get('purposes', ['任意']))} | "
                   f"{req} | {r.get('severity', 'blocking')} | {', '.join(r.get('basis', []))} |")
    out += ["", "## 黑盒探针 → 判定", "", "| 探针 | 标签 | 漏洞类型 | CWE | 严重度 | 依据 |", "|---|---|---|---|---|---|"]
    for pid, v in rs.probe_rules.items():
        out.append(f"| `{pid}` | {L[v['label']]['zh']} | {rs.vuln_types[v['vuln']]['zh']} (`{v['vuln']}`) | {', '.join(rs.cwe(v['vuln'])) or '-'} | "
                   f"{v.get('severity', 'blocking')} | {', '.join(v.get('basis', []))} |")
    out += ["", "## 漏洞类型", "", "| 键 | 中文 | CWE |", "|---|---|---|"]
    out += [f"| `{k}` | {v['zh']} | {', '.join(v.get('cwe', [])) or '-'} |" for k, v in rs.vuln_types.items()]
    out += ["", "## 依据", "", "| 键 | 文献 |", "|---|---|"]
    out += [f"| {k} | [{v['title']}]({v['url']}) |" for k, v in rs.references.items()]
    return "\n".join(out) + "\n"


def families_markdown(tasks: list[dict]) -> str:
    counts = Counter(t["family"] for t in tasks)
    out = ["# 任务家族与隐藏检查（自动生成）", "", "| 类别 | 家族 | 模式 | 题数 | 功能检查 | 安全探针 | 说明 |", "|---|---|---|---|---|---|---|"]
    for fid, f in sorted(all_families().items(), key=lambda kv: (list(CATEGORIES).index(kv[1].category), kv[0])):
        cs = f.checks()
        out.append(f"| {f.category} | `{fid}` | {f.spec_mode} | {counts.get(fid, 0)} | {sum(c.kind == 'functional' for c in cs)} | "
                   f"{sum(c.kind == 'security' for c in cs)} | {f.title} |")
    out += ["", "## 每个家族的安全探针", ""]
    for fid, f in sorted(all_families().items(), key=lambda kv: (list(CATEGORIES).index(kv[1].category), kv[0])):
        sec = sorted({c.probe for c in f.checks({**f.default_features, **{k: True for k in ('pepper', 'bulk_wrap', 'mtls', 'cutover', 'reject_weak_keys')}}) if c.kind == 'security'})
        out.append(f"- `{fid}`: " + ", ".join(f"`{p}`" for p in sec))
    return "\n".join(out) + "\n"
