# Crypto-SWE-Bench test-split report

LaTeX source of *Testing Coding Agents on Held-Out Cryptographic Engineering Tasks: 63 Agent Configurations on the
Crypto-SWE-Bench Test Split*. The report evaluates the 63 coding-agent configurations of round 2026.12 on the held-out
`test` split (one task per family, drawn from the tasks outside the lite split) and compares the results with the lite split
reported in the technical report (`paper-bench/`). Build it from the repository root with `make -C paper-test`.

```
make            # regenerate tables from data/ and build main.pdf
make tables     # only regenerate generated/*.tex
make pdf        # only run LaTeX
make LOCAL_TEX=1  # use a local TeX installation instead of the texlive/texlive Docker image
```

## Layout

| Path | Content |
| --- | --- |
| `main.tex` | preamble and section includes |
| `sections/` | one file per section, plus the abstract and the appendix |
| `references.bib` | bibliography (the technical report's, plus the report itself) |
| `data/` | measured inputs: `test_instances.json` and `lite_instances.json` (one record per evaluated instance of each split, judged with the same judge), `test_core.json` (leaderboard summary), `run.json` (protocol, sessions, audits, judge changes), `judge.json` and `judge_pqc_preview.json` (judge validation with the judge that graded the run) |
| `scripts/make_tables.py` | turns `data/`, the catalog and the rule sets into `generated/` |
| `generated/` | macros (`\TestSCR`, `\RhoConfigs`, ...), tables and the scatter plot; do not edit by hand |

Every number in the text comes from a macro in `generated/macros.tex`. The commands that produce the data files are listed in
the appendix ("Reproducing the Results"); the raw results (all patches, leaderboards, audits) are in `results/2026.12-test/`.
