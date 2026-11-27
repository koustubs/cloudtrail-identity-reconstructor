# Handoff

## Current state (2026-11-03)

- PR #1 (branch `update`) was merged into `main` on 2026-11-03 as merge commit `9cada19`. It holds tool 0.1.0, suite-v1 and the first measured run.
- A review of that merged main on the same day found five defects:
  - IAMUser identity by ARN
  - issuance views not reconciled
  - text time ordering
  - a checker that did not bind principal nodes to raw records
  - an `OverflowError` on extreme offsets

  The fixes, tool 0.2.0, suite-v2 and a new measured run are on branch `fix`, open as a PR into `main` for the owner to review. That PR is not merged.
- Current measured run: `evidence/2026-11-03-r2`, made from code commit `972efec3a71a6800f6dcbf8f783fc730250f5550` on a clean tree under contract-v2. The checker passed 384 of 384. Commits after it change only docs and the README test setup, and add the retained evidence.
- Historical run: `evidence/2026-11-03-r1` (0.1.0, contract-v1) is unchanged. The 0.2.0 checker rechecked it, 361 of 361 (`evidence/2026-11-03-r1-recheck.json`).
- Before and after outputs for the review cases are in `evidence/2026-11-03-review-probes`. Results are in RESULTS.md, and what changed and why is at the end of DESIGN.md.
- All data is synthetic. No genuine CloudTrail export was supplied or tested.
- Tested toolchain: Python 3.13.18 on Ubuntu 24.04.5 x86_64. Locks are in `scripts/requirements-*.lock`, and the bootstrap writes the actual versions to `.local/toolchain.json`.

## CI

- PR #1 (head `89648bc`, then `7da3448`): every job passed.
  - unit tests on 3.12.15 and 3.13.18
  - the experiment job on 3.13.17: 17 integration tests, suite-v1 with 114 assertions, checker 319 of 319 on its own run and on r1
  - windows-smoke on windows-2022, 3.13.17: 56 unit tests and one installed-CLI run
- Branch `fix`: the experiment job now runs suite-v2 under contract-v2, still runs the frozen suite-v1 under contract-v1, and rechecks each retained run under the contract named in its own `run.json`. On Windows only the unit tests and one CLI run are covered. The integration tests use symlinks and a POSIX shell, so they run on Linux only.
- First CI on `fix` (head `9cbabcb`, 3 Nov 2026): the push run and the pull_request run passed every job.

  | job | runner | Python | result |
  | --- | --- | --- | --- |
  | unit | ubuntu-24.04 | 3.12.15 | 100 passed |
  | unit | ubuntu-24.04 | 3.13.17 | 100 passed |
  | experiment | ubuntu-24.04 | 3.13.18 | 27 integration tests passed; suite-v2 all assertions passed, checker 384 of 384; suite-v1 all assertions passed, checker 361 of 361; retained r1 361 of 361 and r2 384 of 384 |
  | windows-smoke | windows-2022 | 3.13.17 | 100 unit tests passed; installed CLI analysed the handwritten fixtures (complete, 2 groups, 2 exact links) |

## Not done yet

1. **Review and merge of the `fix` PR** by the owner.
2. **Live AWS docs from this environment.** docs.aws.amazon.com is still blocked here (proxy 403). The two old TODOs, readOnly AssumeRole keeping responseElements and duplicate delivery with the same eventID, were confirmed on the live pages by the review and are recorded that way in the field map. The IAM unique-id statements were checked in the archived `awsdocs/iam-user-guide` sources.
3. **Metric gaps found in r2**, reported but not changed after the run:
   - The observability rules do not know that a key can be missing from only one view of an issuance (S8 `i4` under loss).
   - They also ignore the caller identity fields (S7 `c6`, `c7`, `c8`).
   - A metrics-v3 could add both. It should be fixed before a run, not after.
4. **Genuine data.** A small genuine or independently sourced export with recorded provenance, expected links and sanitisation would show whether the field handling holds outside the synthetic corpus. Do not upload unreviewed account logs or reusable credentials.
5. **Optional, not started:**
   - a sanitiser for genuine exports (only needed if real files are going to be uploaded)
   - adapters for `lookup-events` and CloudTrail Lake output
   - other STS issuing APIs
   - chains deeper than two hops
   - non-`aws` partitions

## How to reproduce

```bash
python3 scripts/bootstrap.py --venv .venv
.venv/bin/python -m pytest tests
mkdir -p out
.venv/bin/p08-trace evaluate --suite lab/scenarios/suite-v2.json --output out/evaluation-001
.venv/bin/p08-trace check-evidence --evidence out/evaluation-001 --output out/check-001.json --contract lab/contracts/contract-v2.json
.venv/bin/p08-trace check-evidence --evidence evidence/2026-11-03-r2 --output out/check-r2.json --contract lab/contracts/contract-v2.json
.venv/bin/p08-trace check-evidence --evidence evidence/2026-11-03-r1 --output out/check-r1.json --contract lab/contracts/contract-v1.json
.venv/bin/python scripts/review_probes.py --bin .venv/bin --output out/probes
```

The evaluation is deterministic apart from timestamps and timings, so a rerun should give the same relationships and metric counts. The checker needs no network or credentials and never runs anything from the evidence folder.

## Rules for changing things

- The v1 and v2 expectations, ledgers, robustness cases and contracts are frozen. To change a scenario or an expectation, add a new version (for example `suite-v3`, `contract-v3`) with `scripts/write_contract.py`. Old runs keep checking against the contract they were made under.
- Write expectations from the ledgers before running the analyser on a new ledger, and commit them first. If a development run shows an expectation was wrong, record the change and the reason (see RESULTS.md) instead of editing it quietly.
- Never edit files inside `evidence/<run-id>/`. Add a new run folder instead.
- Personal notes (the scoping doc, the cleanup ledger, `working.md`) are kept out of the repo by `.gitignore`.

## Evidence layout

`evidence/2026-11-03-r2/` (and the same for r1) contains:

- `run.json`, `metrics.json`, `assertions.json` and `summary.md`
- `suite/`, a copy of the frozen inputs
- `conditions/<id>/` with `inputs/`, `truth/`, `analysis/`, `metrics.json` and `run.json`
- `robustness/<case>/`
- `MANIFEST.json`, with the hash of every file

Next to them:

- `2026-11-03-r1-check.json` is the original check of r1 (319 of 319).
- `2026-11-03-r1-recheck.json` is the 0.2.0 checker on r1 (361 of 361).
- `2026-11-03-r2-check.json` is the check of r2 (384 of 384).
- `2026-11-03-review-probes/` has the probe outputs before and after the fixes, and the regression test results on both.

The scale corpus is not kept, because it is regenerated from `lab/scenarios/scale-v1.json`. Only its measurements are retained.
