# Crypto-SWE-Bench technical report

LaTeX source of *Crypto-SWE-Bench: Do AI Coding Agents Ship Cryptography That Is Correct, Well-Chosen, and Safely Used?*
The report covers the benchmark design, the hidden acceptance pipeline, the validation of the judge and a first evaluation of
63 coding-agent configurations on the lite split. Build it from the repository root with `make -C paper-bench`.

```
make            # regenerate tables from data/ and build main.pdf
make tables     # only regenerate generated/*.tex
make pdf        # only run LaTeX
make LOCAL_TEX=1  # use a local TeX installation instead of the texlive/texlive Docker image
```

## Layout

| Path | Content |
| --- | --- |
| `main.tex` | preamble, abstract, section includes |
| `sections/` | one file per section, plus the appendix |
| `figures/pipeline.tex` | TikZ pipeline figure |
| `references.bib` | bibliography |
| `data/` | measured inputs: judge validation (core and PQC preview track), leaderboards of the pseudo-submission and preview reference runs, the re-judging summary under the draft rule set, machine and timing data, and the agent evaluation (`agents_*.json`, written by `tools/agent_eval/export_results.py`) |
| `scripts/make_tables.py` | turns `data/`, the catalog, the rule set and the family registry into `generated/`; `scripts/agents_tables.py` adds the agent-evaluation tables |
| `generated/` | macros (`\NTasks`, `\Recall`, ...) and tables; do not edit by hand |

Every number in the text comes from a macro in `generated/macros.tex`, so after re-running the judge or an evaluation, copy
the new JSON files into `data/` and run `make`. The commands that produce the data files are listed in the appendix
("Reproducing the Results").
