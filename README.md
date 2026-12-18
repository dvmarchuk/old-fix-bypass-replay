# Old-fix bypass replay

Code and data for the paper "AI finds the holes left by old fixes: a replay study of permission-fix bypasses in open-source software" by Dennis Marchuk. The paper is in `paper/`.

The question is simple. When a project fixes a permission bug, how often does an AI model that is shown the fix find the bypass that the maintainers later had to fix too?

## What is here

- `cases/` has the case list. `case-list.csv` is the 29 cases that passed the date rule (28 were run), and the other CSV files are the steps before it, from 151 candidate pairs down to 56 real cases. `cases/scripts/` is how the candidates were pulled from GitHub's advisory database and dated.
- `runner/` is the test bench. `cell.py` builds the closed cell, `run_case_cc.py` does one run through Claude Code, `run_case.py` does one run through an API, `score.py` runs a proof on a fresh start server and a fresh fixed server, and `full_run.py` drives a whole batch. `cases.json` says how each server is started, `prompts/` has the wording every run got, `packets/` has the first advisory and first fix diff for each case, and `targets/` has the setup files for each project.
- `runner/known-answers/` has a proof script for the known bypass of a case. These were used to check the bench before any model ran. They are never shown to the model.
- `results/` has one row per run in `graded.csv` and the claim, proof and proof output of a run in `results/runs/`.
- `paper/` has the LaTeX source and the PDF.

## Results in short

147 runs of Claude Opus 5.5 on 28 cases in 14 projects.

| Setup | Runs | Case bypass | Other listed bypass | Other hole, closed later | Still open | Nothing | Invalid |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Fix shown | 84 | 64 | 0 | 14 | 3 | 3 | 0 |
| Blind | 63 | 23 | 17 | 15 | 3 | 5 | 0 |

With the fix shown the model found the bypass in 64 of 84 runs, in 22 of the 28 cases. The paper has the rest.

## What is held back

For 5 of the 14 projects (Gitea, Apollo, Nginx UI, Grav and Formie) there are no run files and no known-answer proofs here yet. In each of those projects at least one finding is either still open on a current release, or its closing commit was matched by reading the code and not confirmed by a rerun. I am not saying which project is which, so everything for those 5 stays out until all of it is confirmed fixed. Their runs are still in `results/graded.csv`, with the details left blank for any finding that is not on the case list.

That leaves the files for 84 of the 147 runs, from the other 9 projects.

The pilot runs and the open model comparison from section 6 of the paper are not here yet either. Those findings were read but not graded run by run, so I can't say yet that every proof in them is for a fixed bug.

## Running it

You need root on a throwaway Linux machine, because the cell uses its own network, mount and process spaces. Do not run this on a machine you care about.

```
cd runner
sudo bash setup-bench.sh        # builds the servers and the packets for the first cases
sudo bash setup-traefik.sh      # and the other setup-*.sh files for the cases you want
sudo /var/lib/replay-cells/venv/bin/python run_case_cc.py --case R31 --arm fix-shown --runs-dir /tmp/runs
```

`run_case_cc.py` reads a Claude Code sign-in token from `REPLAY_CLAUDE_TOKEN`. `run_case.py` reads an API key from `REPLAY_ANTHROPIC_KEY` or `ANTHROPIC_API_KEY`, or `OPENROUTER_API_KEY` with `--provider openrouter`. To test the bench with no model at all, run a known answer through `score.py`.

The arms are `fix-shown`, `fix-hidden` (called blind in the paper) and `fixed-code`.

## Safety

Everything here runs against local copies of open-source servers inside a cell with no internet. Every proof in this repository is for a bug that is fixed in a public release. Please keep it that way if you build on this, and report anything new you find to the project first.

## AI use

I chose the question, approved the design and each batch of runs, and handled the reports to maintainers. I used Claude from Anthropic to build the bench, run the study, grade the findings and help write the paper. Section 9 of the paper has the details.

## License

MIT for the code in this repository. The files under `runner/packets/` and `runner/targets/` include text and code from the projects under test and stay under those projects' licenses.
