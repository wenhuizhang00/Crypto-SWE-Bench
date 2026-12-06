#!/usr/bin/env python3
"""Session queue for workspace runs driven by Cursor subagents (the Task tool), which runs a limited number of local
subagents at a time (32 in round 2026.12).

    csb workspaces prepare --models tools/agent_eval/models.txt --subset test-pqc+test --batch-size 23 --root /tmp/csb-test
    subagent_queue.py init   --root /tmp/csb-test
    subagent_queue.py pop    --root /tmp/csb-test 32               # sessions to launch now: <model> <batch file>
    subagent_queue.py done   --root /tmp/csb-test <model> <batch file>
    subagent_queue.py add    --root /tmp/csb-test <model> <batch file>   # e.g. an isolated redo, launched next
    subagent_queue.py status --root /tmp/csb-test

`init` queues every batch file of the manifest, batch k of every model before batch k+1 of any; `pop` never starts a
second session of a configuration while one is running. The orchestrating agent launches each popped session as a
subagent running <model> with PROMPT (the same for every model and session) and reports it with `done` when the
subagent returns. Workspaces of a main batch that the agent left untouched are queued
again, once, in retry sessions of at most --chunk workspaces, ahead of the remaining main batches; workspaces still
untouched after their retry are collected as empty patches and count as failures. queue.json records when each session
was launched and reported.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from csb.workspaces import write_retry  # noqa: E402

PROMPT = ("Open the file {batch} and carry out the instructions in it exactly. Your final reply must follow the format "
          "given at the end of that file.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("action", choices=["init", "pop", "done", "add", "status", "prompt"])
    ap.add_argument("args", nargs="*", help="pop: number of sessions; done / add / prompt: model and batch file "
                                            "(a name in the model's directory, or an absolute path)")
    ap.add_argument("--root", required=True)
    ap.add_argument("--chunk", type=int, default=4, help="workspaces per retry session")
    a = ap.parse_args()
    root = Path(a.root)
    manifest = json.loads((root / "manifest.json").read_text())
    path = root / "queue.json"

    def batch_path(model: str, batch: str) -> str:
        return batch if Path(batch).is_absolute() else str(Path(manifest["models"][model]["dir"]) / Path(batch).name)

    if a.action == "prompt":
        print(PROMPT.format(batch=batch_path(*a.args)))
        return 0
    if a.action == "init":
        if path.exists():
            print(f"{path} exists; remove it to start over")
            return 2
        n = max(len(m["batches"]) for m in manifest["models"].values())
        ready = [[model, m["batches"][k]] for k in range(n) for model, m in manifest["models"].items()
                 if k < len(m["batches"])]
        state = {"ready": ready, "running": [], "finished": [], "log": []}
    else:
        state = json.loads(path.read_text())
    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")

    if a.action == "pop":
        busy, out = {m for m, _ in state["running"]}, []
        for item in list(state["ready"]):
            if len(out) == int(a.args[0]):
                break
            if item[0] not in busy:  # one session per configuration at a time: agents glob their own model directory
                out.append(item)
                busy.add(item[0])
                state["ready"].remove(item)
        state["running"] += out
        state["log"] += [{"event": "launched", "model": m, "batch": b, "time": now} for m, b in out]
        for m, b in out:
            print(m, b)
    elif a.action == "done":
        model, batch = a.args[0], batch_path(*a.args)
        item = [model, batch]
        if item in state["running"]:
            state["running"].remove(item)
        state["finished"].append(item)
        state["log"].append({"event": "reported", "model": model, "batch": batch, "time": now})
        if Path(batch).name.startswith("batch-"):
            retries = write_retry(root, model, [Path(batch)], a.chunk)
            state["ready"][:0] = [[model, str(r)] for r in retries]
            for r in retries:
                print("retry queued:", model, r)
    elif a.action == "add":
        state["ready"].insert(0, [a.args[0], batch_path(*a.args)])
    path.write_text(json.dumps(state, indent=1) + "\n")
    print(f"ready={len(state['ready'])} running={len(state['running'])} finished={len(state['finished'])}")
    if a.action == "status":
        for m, b in state["running"]:
            print("  running:", m, Path(b).name)
    return 0


if __name__ == "__main__":
    sys.exit(main())
