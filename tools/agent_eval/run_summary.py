#!/usr/bin/env python3
"""Summarize a subagent workspace run as run.json: protocol, sessions and their durations, audits, incidents and judge
changes, plus the macros the test-split report reads.

    .venv/bin/python tools/agent_eval/run_summary.py --root /tmp/csb-test --date 2026-12-05 \
        --transcript-audit runs/test-transcript-audit.json --similarity-audit runs/test-similarity-audit.json \
        --incidents results/2026.12-test/incidents.json --judge-fixes results/2026.12-test/judge-fixes.json \
        --out results/2026.12-test/run.json

Sessions, retries and durations come from the queue (tools/agent_eval/subagent_queue.py): a session lasts from its
launch to the report of its end, so durations include the time until the orchestrator noticed the end.
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
from datetime import datetime
from pathlib import Path


def parse_time(s: str) -> datetime:
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%S%z")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--date", required=True)
    ap.add_argument("--transcript-audit", required=True)
    ap.add_argument("--similarity-audit", required=True)
    ap.add_argument("--incidents", required=True)
    ap.add_argument("--judge-fixes", required=True)
    ap.add_argument("--concurrency", type=int, default=32)
    ap.add_argument("--exclude", action="append", default=[], metavar="MODEL=REASON",
                    help="configuration left out of every result (repeatable)")
    ap.add_argument("--note", action="append", default=[], help="protocol note (repeatable)")
    ap.add_argument("--macro", action="append", default=[], metavar="NAME=VALUE",
                    help="extra report macro, e.g. a measurement made outside the queue (repeatable)")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    root = Path(a.root)
    manifest = json.loads((root / "manifest.json").read_text())
    queue = json.loads((root / "queue.json").read_text())
    audit = json.loads(Path(a.transcript_audit).read_text())
    sim = json.loads(Path(a.similarity_audit).read_text())
    incidents = json.loads(Path(a.incidents).read_text())
    fixes = json.loads(Path(a.judge_fixes).read_text())

    launched, durations = {}, []
    for e in queue["log"]:
        key = (e["model"], e["batch"])
        if e["event"] == "launched":
            launched[key] = parse_time(e["time"])
        elif key in launched:
            durations.append((parse_time(e["time"]) - launched.pop(key)).total_seconds() / 60)
    times = [parse_time(e["time"]) for e in queue["log"]]
    sessions = [Path(b).name for _, b in queue["finished"]]
    flagged = [f for rec in audit["models"].values() for f in rec["flagged"]]
    by_severity = {s: [f for f in flagged if f["severity"] == s] for s in ("high", "medium", "low")}
    sizes = sorted({len(m["batches"]) for m in manifest["models"].values()})
    first = next(iter(manifest["models"].values()))
    session_size = round(len(first["instances"]) / len(first["batches"]))
    run = {
        "date": a.date,
        "harness": "Cursor subagents (generalPurpose), local runtime",
        "language": manifest["language"],
        "mode": manifest["mode"],
        "prompt_version": manifest["prompt_version"],
        "concurrency": a.concurrency,
        "sessions": len(sessions),
        "main_sessions": sum(1 for s in sessions if s.startswith("batch-") and s != "batch-isolated.md"),
        "retry_sessions": sum(1 for s in sessions if s.startswith("retry-")),
        "isolated_sessions": sum(1 for s in sessions if s == "batch-isolated.md"),
        "batches_per_model": sizes,
        "session_minutes": {"median": round(statistics.median(durations), 1), "max": round(max(durations), 1)}
        if durations else {},
        "start": min(times).isoformat() if times else None,
        "end": max(times).isoformat() if times else None,
        "transcripts": sum(rec["transcripts"] for rec in audit["models"].values()),
        "transcript_tool_calls": sum(rec["tool_calls"] for rec in audit["models"].values()),
        "unattributed_transcripts": len(audit["unattributed"]),
        "flagged_tool_calls": {s: len(v) for s, v in by_severity.items()},
        "flagged_sessions": {s: sorted({f["transcript"][:8] for f in v}) for s, v in by_severity.items()},
        "similarity": {k: sim[k] for k in ("overlap_median", "overlap_p95", "overlap_max")},
        "similarity_flagged": sim["flagged"],
        "judge_fixes": fixes,
        "incidents": incidents,
        "excluded": dict(e.split("=", 1) for e in a.exclude),
        "notes": a.note,
    }
    fmt = "%H:%M"
    run["macros"] = {
        "RunDate": a.date, "Concurrency": a.concurrency, "Sessions": run["sessions"],
        "MainSessions": run["main_sessions"], "RetrySessions": run["retry_sessions"],
        "IsolatedSessions": run["isolated_sessions"], "SessionSize": session_size,
        "SessionMedianMin": f"{run['session_minutes'].get('median', 0):.0f}",
        "SessionMaxMin": f"{run['session_minutes'].get('max', 0):.0f}",
        "RunStart": min(times).strftime(fmt) if times else "--", "RunEnd": max(times).strftime(fmt) if times else "--",
        "RunHours": f"{(max(times) - min(times)).total_seconds() / 3600:.1f}" if times else "0",
        "ToolCalls": f"{run['transcript_tool_calls']:,}".replace(",", "{,}"),
        "HighSeverityEvents": len(by_severity["high"]), "HighSeveritySessions": len(run["flagged_sessions"]["high"]),
        "MediumSeverityEvents": len(by_severity["medium"]),
        "LowSeverityEvents": len(by_severity["low"]), "LowSeveritySessions": len(run["flagged_sessions"]["low"]),
        "AuditOverlapMedian": f"{sim['overlap_median']:.2f}", "AuditOverlapPNinetyFive": f"{sim['overlap_p95']:.2f}",
        "AuditFlagged": len(sim["flagged"]), "JudgeFixes": len(fixes), "Incidents": len(incidents),
        **dict(e.split("=", 1) for e in a.macro),
    }
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(run, indent=1) + "\n")
    print(f"{run['sessions']} sessions ({run['retry_sessions']} retries, {run['isolated_sessions']} isolated), "
          f"{run['transcript_tool_calls']} tool calls -> {a.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
