#!/usr/bin/env python3
"""Run Cursor agents on prepared Crypto-SWE-Bench workspaces with the Cursor SDK (local runtime).

    csb workspaces prepare --models tools/agent_eval/models.txt --subset lite+lite-pqc --root /tmp/csb-ws
    export CURSOR_API_KEY=...                      # Cursor dashboard -> Integrations
    .venv/bin/python tools/agent_eval/run_cursor_sdk.py --root /tmp/csb-ws --parallel 8
    csb workspaces collect --root /tmp/csb-ws --out runs/preds-lite.jsonl

One agent per workspace, given the per-workspace form of the batch instructions (csb.workspaces.TASK_PROMPT).
Each run's status, duration and token usage go to <workspace>.agent.json next to the workspace; existing logs make
the script resumable (--retry re-runs workspaces whose last run did not finish). Model ids such as
`claude-opus-5-5-high` are resolved against Cursor.models.list(): an exact model id, or a model id followed by the
value of one of its variants' parameters.
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from csb.workspaces import task_prompt  # noqa: E402


def resolve_model(slug: str, models) -> str | dict:
    by_id = {m.id: m for m in models}
    if slug in by_id:
        return slug
    for mid in sorted(by_id, key=len, reverse=True):
        if not slug.startswith(mid + "-"):
            continue
        suffix = slug[len(mid) + 1:]
        for v in by_id[mid].variants:
            if suffix in {p.value for p in v.params} or suffix == v.display_name.lower().replace(" ", "-"):
                return {"id": mid, "params": [{"id": p.id, "value": p.value} for p in v.params]}
    raise SystemExit(f"cannot resolve model {slug!r}; --list-models shows the ids and variants this account can use")


def _plain(obj):
    if dataclasses.is_dataclass(obj):
        return dataclasses.asdict(obj)
    return obj


def run_one(workspace: str, model, api_key: str, sandbox: bool | None) -> tuple[str, str]:
    from cursor_sdk import Agent, AgentOptions, CursorAgentError, LocalAgentOptions
    local = LocalAgentOptions(cwd=workspace, sandbox_options={"enabled": sandbox} if sandbox is not None else None)
    started = time.time()
    try:
        r = Agent.prompt(task_prompt(workspace), AgentOptions(api_key=api_key, model=model, local=local))
        rec = {"status": r.status, "run_id": r.id, "agent_id": r.agent_id, "duration_ms": r.duration_ms,
               "usage": _plain(r.usage), "error_code": r.error_code, "error_message": r.error_message}
    except CursorAgentError as e:
        rec = {"status": "startup_error", "error": e.message, "retryable": getattr(e, "is_retryable", None)}
    rec.update(model=model, wall_s=round(time.time() - started, 1), runner="cursor-sdk")
    Path(workspace + ".agent.json").write_text(json.dumps(rec, indent=1) + "\n")
    return workspace, rec["status"]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", default="/tmp/csb-ws", help="directory written by `csb workspaces prepare`")
    ap.add_argument("--models", nargs="*", help="only these models from the manifest")
    ap.add_argument("--parallel", type=int, default=4)
    ap.add_argument("--sandbox", choices=["on", "off"], help="Cursor terminal sandbox for the agents (SDK default if unset)")
    ap.add_argument("--retry", action="store_true", help="re-run workspaces whose last run did not finish")
    ap.add_argument("--list-models", action="store_true")
    a = ap.parse_args()

    api_key = os.environ.get("CURSOR_API_KEY")
    if not api_key:
        print("set CURSOR_API_KEY (Cursor dashboard -> Integrations)", file=sys.stderr)
        return 1
    from cursor_sdk import Cursor
    available = Cursor.models.list(api_key=api_key)
    if a.list_models:
        for m in available:
            print(m.id, "|", "; ".join(", ".join(f"{p.id}={p.value}" for p in v.params) for v in m.variants))
        return 0

    manifest = json.loads((Path(a.root) / "manifest.json").read_text())
    sandbox = None if a.sandbox is None else a.sandbox == "on"
    jobs = []
    for model, m in manifest["models"].items():
        if a.models and model not in a.models:
            continue
        selection = resolve_model(model, available)
        for e in m["instances"]:
            log = Path(e["path"] + ".agent.json")
            if log.exists() and (not a.retry or json.loads(log.read_text()).get("status") == "finished"):
                continue
            jobs.append((e["path"], selection))
    print(f"{len(jobs)} agent runs", flush=True)
    failed = 0
    with ProcessPoolExecutor(max_workers=a.parallel) as ex:
        for fut in as_completed([ex.submit(run_one, ws, sel, api_key, sandbox) for ws, sel in jobs]):
            ws, status = fut.result()
            failed += status != "finished"
            print(f"{status:14s} {ws}", flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
