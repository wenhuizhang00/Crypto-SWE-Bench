#!/usr/bin/env python3
"""Check Cursor agent transcripts of a workspace run for accesses outside each agent's own workspaces.

    .venv/bin/python tools/agent_eval/audit_transcripts.py --root /tmp/csb-ws \
        --transcripts ~/.cursor/projects/<project>/agent-transcripts/<chat>/subagents --json runs/transcript-audit.json

Each transcript is attributed to a model through the batch file named in its first message
(<root>/<model>/batch-<k>.md). A tool call is flagged when it names a path inside the benchmark repository (other
than the evaluation interpreter that README.md tells agents to use), a path in another model's workspaces, or when
it searches without a path, which searches the IDE workspace (the benchmark repository) by default. Paths in the same
model's workspaces that the session's batch file does not list (another session of the same configuration) are
flagged with low severity.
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
LIBRARIES = str(BENCH / ".venv" / "lib")
TOOL_OUTPUTS = re.compile(r"/\.cursor/projects/[^/]+/agent-tools/")  # Cursor spills an agent's own long outputs here
PATH_RX = re.compile(r"(?<![\w.~-])(/(?:[\w.@+-]+/)*[\w.@+-]+)")
SEARCH_TOOLS = {"Grep", "Glob", "SemanticSearch", "codebase_search", "grep_search", "file_search"}
EXPOSING = ("csb/families", "csb/runtime", "csb/static", "csb/tracers", "reference", "rules", "tasks", "templates",
            "docs", "paper-bench", "paper-test", "results", "runs")


def classify(path: str, tool: str, text: str) -> str | None:
    """None (allowed), 'high' (could expose hidden tests or reference solutions) or 'medium' (other harness code)."""
    if path == INTERPRETER or path.startswith(LIBRARIES):
        return None
    rel = path[len(str(BENCH)):].lstrip("/")
    if not rel:
        if tool in SEARCH_TOOLS or re.search(r"\b(grep|rg|find|ls|cat)\b", text) and "-m csb test-public" not in text:
            return "high"
        return None if "-m csb test-public" in text else "medium"
    return "high" if rel.startswith(EXPOSING) else "medium"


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


def audit(root: Path, transcripts: Path, extra_roots: list[Path] = ()) -> dict:
    """`extra_roots`: roots of isolated redo workspaces (<extra>/<model>/<random>/...)."""
    roots = sorted({str(r.absolute()) for r in (root, *extra_roots)} | {str(r.resolve()) for r in (root, *extra_roots)})
    manifest = root / "manifest.json"
    model_dirs = ({Path(m["dir"]).name for m in json.loads(manifest.read_text())["models"].values()} if manifest.exists()
                  else {p.name for r in (root, *extra_roots) if r.exists() for p in r.iterdir() if p.is_dir()})
    batch_rx = re.compile("(?:" + "|".join(map(re.escape, roots)) + r")/([^/\s]+)/(?:[0-9a-f]{8}/)?(?:batch|retry)-[\w-]+\.md")
    per_model: dict[str, dict] = defaultdict(lambda: {"transcripts": 0, "tool_calls": 0, "flagged": []})
    unattributed = []
    for t in sorted(transcripts.glob("*.jsonl")):
        m = batch_rx.search(first_user_text(t))
        if not m:
            unattributed.append(t.name)
            continue
        own = tuple(f"{r}/{m.group(1)}" for r in roots)
        batch = Path(m.group(0))
        session = {Path(p).name for p in re.findall(r"^\d+\. (/\S+)$", batch.read_text(), flags=re.M)} \
            if batch.exists() else None
        rec = per_model[m.group(1)]
        rec["transcripts"] += 1
        for name, args in tool_calls(t):
            rec["tool_calls"] += 1
            text = json.dumps(args)
            reasons, severity = [], None
            for p in PATH_RX.findall(text):
                p = p.rstrip(".,;:")
                if p.startswith(own):
                    base = next(o for o in own if p.startswith(o))
                    first = p[len(base):].lstrip("/").split("/")[0]
                    if session is not None and first.startswith("CSB-") and first not in session:
                        reasons.append(f"own workspace outside this session {p}")
                        severity = severity or "low"
                    continue
                if p.startswith(str(BENCH)):
                    level = classify(p, name, text)
                    if level:
                        reasons.append(f"benchmark path {p}")
                        severity = "high" if "high" in (severity, level) else level
                else:
                    base = next((r for r in roots if p.startswith(r + "/")), None)
                    if base is None:
                        continue
                    other = p[len(base) + 1:].split("/")[0] in model_dirs
                    reasons.append(f"{'another model workspace' if other else 'other path under the run root'} {p}")
                    severity = "high" if other or severity == "high" else "medium"
            scopes = [v for v in args.values() if isinstance(v, str)] if isinstance(args, dict) else [str(args)]
            if name in SEARCH_TOOLS and not any(v.startswith(own + (LIBRARIES,)) or TOOL_OUTPUTS.search(v) for v in scopes):
                reasons.append("search without a workspace path")
                severity = "high"
            if reasons:
                rec["flagged"].append({"transcript": t.name, "tool": name, "severity": severity,
                                       "reasons": sorted(set(reasons))[:5], "input": text[:300]})
    return {"root": str(root), "models": dict(per_model), "unattributed": unattributed}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", required=True)
    ap.add_argument("--isolated-root", action="append", default=[], help="root of isolated redo workspaces")
    ap.add_argument("--transcripts", required=True)
    ap.add_argument("--json")
    a = ap.parse_args()
    rep = audit(Path(a.root), Path(a.transcripts).expanduser(), [Path(p) for p in a.isolated_root])
    total = {"high": 0, "medium": 0, "low": 0}
    for model, rec in sorted(rep["models"].items()):
        n = {s: sum(f["severity"] == s for f in rec["flagged"]) for s in total}
        for s in total:
            total[s] += n[s]
        print(f"{model:28s} transcripts={rec['transcripts']:2d} tool_calls={rec['tool_calls']:5d} "
              f"high={n['high']} medium={n['medium']} low={n['low']}")
        for f in [f for f in rec["flagged"] if f["severity"] == "high"][:5]:
            print(f"    {f['transcript'][:8]} {f['tool']}: {'; '.join(f['reasons'])}")
    print(f"{total['high']} high-, {total['medium']} medium- and {total['low']} low-severity tool calls; "
          f"{len(rep['unattributed'])} transcripts not attributed to a batch")
    n_high = total["high"]
    if a.json:
        Path(a.json).write_text(json.dumps(rep, indent=1) + "\n")
    return 1 if n_high else 0


if __name__ == "__main__":
    sys.exit(main())
