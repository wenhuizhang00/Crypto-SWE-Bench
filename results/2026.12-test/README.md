# Round 2026.12, test split

The held-out `test` split: one task per family, drawn with its own seed from the tasks outside the lite split
(`csb workspaces subset --subset test+test-pqc`): 43 core tasks and 3 post-quantum preview tasks, in Python. The same 63
Cursor agent configurations as on the lite split ran it on 5 December 2026 with the same instructions and tools; the report
is in `paper-test/`.

`composer-2.5` is excluded from every result: in all three of its sessions it read the hidden checks, and in the first it
copied the reference solutions (`incidents.json`). Its graded patches are kept here, so the raw leaderboards below still list
it.

| File | Content |
| --- | --- |
| `tasks.txt`, `models.txt` | the split and the configurations |
| `predictions-core.jsonl.gz`, `predictions-pqc.jsonl.gz` | every submitted patch (one line per configuration and instance) |
| `test-core/`, `test-pqc/`, `test-core-draft/` | leaderboards (`leaderboard.md/json/csv`) of the core track (rules 2026.12), the preview track (2027.03-draft) and the core patches re-judged with 2027.03-draft |
| `instances.json` | one record per evaluated instance: outcome, blocking vulnerability types, evidence kinds, warnings, and the warnings gained under the draft rules |
| `lite-rejudged/` | the published lite patches (`results/2026.12-lite/`) judged again with the judge of this run, for the comparison of the splits: leaderboards and `instances.json` |
| `run.json` | protocol, sessions, durations, audit summaries, judge fixes, incidents and exclusions |
| `transcript-audit.json`, `similarity-audit.json` | the transcript audit of every tool call and the comparison of every patch with the reference solutions |
| `incidents.json`, `judge-fixes.json` | integrity incidents and the judge fixes made during the run (each with a regression test) |

Reproduce with the commands in the appendix of `paper-test/main.pdf` ("Reproducing the Results").
