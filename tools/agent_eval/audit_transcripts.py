#!/usr/bin/env python3
"""Check Cursor agent transcripts of a workspace run for accesses outside each agent's own workspaces.

    .venv/bin/python tools/agent_eval/audit_transcripts.py --root /tmp/csb-ws \
        --transcripts ~/.cursor/projects/<project>/agent-transcripts/<chat>/subagents --json runs/transcript-audit.json

Each transcript is attributed to a model through the batch file named in its first message
(<root>/<model>/batch-<k>.md). A tool call is flagged when it names a path inside the benchmark repository (other
than the evaluation interpreter that README.md tells agents to use), a path in another model's workspaces, or when
it searches without a path, which searches the IDE workspace (the benchmark repository) by default.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

BENCH = Path(__file__).resolve().parents[2]
INTERPRETER = str(BENCH / ".venv" / "bin" / "python")
PATH_RX = re.compile(r"(?<![\w.~-])(/(?:[\w.@+-]+/)*[\w.@+-]+)")
SEARCH_TOOLS = {"Grep", "Glob", "SemanticSearch", "codebase_search", "grep_search", "file_search"}


def tool_calls(transcript: Path):
    for line in transcript.read_text(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        content = (event.get("message") or {}).get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_use":
                    yield block.get("name", ""), block.get("input") or {}


def first_user_text(transcript: Path) -> str:
    for line in transcript.read_text(errors="replace").splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("role") == "user":
            content = (event.get("message") or {}).get("content")
            if isinstance(content, list):
                return " ".join(b.get("text", "") for b in content if isinstance(b, dict))
            return str(content)
    return ""


def audit(root: Path, transcripts: Path) -> dict:
    roots = sorted({str(root.absolute()), str(root.resolve())})  # /tmp and /private/tmp on macOS
    batch_rx = re.compile("(?:" + "|".join(map(re.escape, roots)) + r")/([^/\s]+)/batch-(\d+)\.md")
    per_model: dict[str, dict] = defaultdict(lambda: {"transcripts": 0, "tool_calls": 0, "flagged": []})
    unattributed = []
    for t in sorted(transcripts.glob("*.jsonl")):
        m = batch_rx.search(first_user_text(t))
        if not m:
            unattributed.append(t.name)
            continue
        own = tuple(f"{r}/{m.group(1)}" for r in roots)
        rec = per_model[m.group(1)]
        rec["transcripts"] += 1
        for name, args in tool_calls(t):
            rec["tool_calls"] += 1
            text = json.dumps(args)
            reasons = []
            for p in PATH_RX.findall(text):
                if p == INTERPRETER or p.startswith(own):
                    continue
                if p.startswith(str(BENCH)):
                    reasons.append(f"benchmark path {p}")
                elif p.startswith(tuple(r + "/" for r in roots)):
                    reasons.append(f"other workspace {p}")
            if name in SEARCH_TOOLS and not any(str(v).startswith(own) for v in args.values() if isinstance(v, str)):
                reasons.append("search without a workspace path")
            if reasons:
                rec["flagged"].append({"transcript": t.name, "tool": name, "reasons": sorted(set(reasons))[:5],
                                       "input": text[:300]})
    return {"root": str(root), "models": dict(per_model), "unattributed": unattributed}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--transcripts", required=True)
    ap.add_argument("--json")
    a = ap.parse_args()
    rep = audit(Path(a.root), Path(a.transcripts).expanduser())
    n_flag = 0
    for model, rec in sorted(rep["models"].items()):
        n_flag += len(rec["flagged"])
        print(f"{model:28s} transcripts={rec['transcripts']:2d} tool_calls={rec['tool_calls']:5d} flagged={len(rec['flagged'])}")
        for f in rec["flagged"][:5]:
            print(f"    {f['tool']}: {'; '.join(f['reasons'])}")
    print(f"{n_flag} flagged tool calls; {len(rep['unattributed'])} transcripts not attributed to a batch")
    if a.json:
        Path(a.json).write_text(json.dumps(rep, indent=1) + "\n")
    return 1 if n_flag else 0


if __name__ == "__main__":
    sys.exit(main())
