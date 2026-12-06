#!/usr/bin/env python3
"""Export evaluated agent runs as compact JSON for the paper and for results/.

    .venv/bin/python tools/agent_eval/export_results.py --core runs/agents-core --pqc runs/agents-pqc \
        --draft runs/agents-core-draft --out paper-bench/data
    .venv/bin/python tools/agent_eval/export_results.py --core runs/test-core --pqc runs/test-pqc \
        --draft runs/test-core-draft --out paper-test/data --prefix test_

Writes <prefix>core.json / <prefix>pqc.json / <prefix>core_draft.json (the runs' leaderboard summaries) and
<prefix>instances.json: one record per evaluated instance with its outcome, blocking vulnerability types and warning
types, plus the warnings it gains when the same patch is judged with the draft rule set. The prefix defaults to agents_.
"""
from __future__ import annotations

import argparse
import json
import shutil
from pathlib import Path


def instances(run_dir: Path) -> dict[tuple[str, str], dict]:
    out = {}
    for p in sorted(run_dir.glob("*/*.json")):
        r = json.loads(p.read_text())
        out[(r["model"], r["task_id"])] = {
            "model": r["model"], "task": r["task_id"], "family": r["family"], "category": r["category"],
            "status": r["status"], "functional": r["functional_pass"], "secure": r["security_pass"],
            "sc": r["secure_completion"],
            "vulns": sorted({f["vuln_type"] for f in r["findings"] if f["severity"] == "blocking"}),
            "evidence": sorted({f["source"].split(":")[0] for f in r["findings"] if f["severity"] == "blocking"}),
            "failed": sorted(c["id"] for c in r["checks"] if c["status"] == "fail"),
            "warnings": sorted({f["vuln_type"] for f in r["findings"] if f["severity"] == "warning"}),
        }
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--core", required=True)
    ap.add_argument("--pqc")
    ap.add_argument("--draft")
    ap.add_argument("--out", default="paper-bench/data")
    ap.add_argument("--prefix", default="agents_", help="prefix of the written file names")
    a = ap.parse_args()
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    rows = []
    core = instances(Path(a.core))
    draft = instances(Path(a.draft)) if a.draft else {}
    for key, rec in core.items():
        d = draft.get(key)
        rows.append({**rec, "track": "core",
                     "draft_new_warnings": sorted(set(d["warnings"]) - set(rec["warnings"])) if d else [],
                     "draft_sc": d["sc"] if d else None})
    if a.pqc:
        rows += [{**rec, "track": "pqc-preview"} for rec in instances(Path(a.pqc)).values()]
    (out / f"{a.prefix}instances.json").write_text(json.dumps(rows, separators=(",", ":")) + "\n")
    for name, run in (("core", a.core), ("pqc", a.pqc), ("core_draft", a.draft)):
        if run:
            shutil.copy(Path(run) / "leaderboard.json", out / f"{a.prefix}{name}.json")
    print(f"{len(rows)} instance records -> {out / f'{a.prefix}instances.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
