# cloudtrail-identity-attribution (P08)

`p08-trace` is an offline analyser for CloudTrail records. It answers one question:

> Which recorded activities belong to the same assumed-role credential, which of those can be tied to an observed AssumeRole call, and what is still unknown when records or fields are missing?

It groups AssumedRole activity by the recorded `(accountId, accessKeyId)` pair. It links a group to a successful `sts:AssumeRole` only when the issued key in the response matches exactly and every view of that call agrees. It follows role chains up to two hops to a recorded IAM user, identified by account plus `principalId` (not by ARN, since user names get reused and renamed). Every link cites the record, the file it came from and the JSON pointers it used. When the evidence is missing, the tool says so and names the gap instead of guessing from session names, source identity, IP address or timing.

It needs no AWS account and no credentials, and it runs fully offline after setup.

## Actual result

All results so far come from **controlled synthetic records** rendered from hand-written scenario ledgers. No genuine AWS export has been supplied or tested.

A review on 2026-11-03 found five defects in the first version (tool 0.1.0) that its tests and its own checker missed:
- IAM users were identified by ARN.
- Disagreeing views of one issuance could be ignored.
- Times were compared as text.
- The checker did not bind principal nodes to the raw records.
- An extreme timezone offset crashed the run.

They are fixed in 0.2.0, with tests that fail on the old code. The details are in [DESIGN.md](DESIGN.md#changes-after-the-2026-11-03-review).

Current measured run `evidence/2026-11-03-r2` (commit `972efec`, suite-v2, nine scenarios including identity lifecycle, issuance views and sub-second times):
- Across 21 conditions, the evidence-based grouping made **0 false merges and 0 incorrect origin or parent links**. That held under shuffling, duplicates, 10/30/50% event loss and field removal.
- A label-only baseline that groups by account plus assumed-role ARN made 30 false-merge pairs on the same complete data.
- In these scenarios, missing evidence lowered coverage and did not produce wrong links. Visible-activity coverage went from 42/58 on complete data to 11/31, 9/31 and 9/33 for the three seeds at 50% event loss.

These are small hand-built scenarios, so this says how the rules behave on these cases, not on CloudTrail in general.

The first run `evidence/2026-11-03-r1` (0.1.0, suite-v1) is kept unchanged as the historical result. The fixed code gives the same metrics and relationships on suite-v1, and the stronger checker still passes that run, 361 of 361 checks. Details are in [RESULTS.md](RESULTS.md).

## Setup

Python 3.12 or newer. The runtime uses only the standard library. The bootstrap installs the hash-pinned build and test tools into `.venv` and then installs the package itself (not editable).

```bash
python3 scripts/bootstrap.py --venv .venv
```

## Usage

Render one scenario ledger into input files, with the ground truth kept in a separate folder:

```bash
mkdir -p out
.venv/bin/p08-trace generate --scenario lab/scenarios/s4-role-chain.json --seed 101 --output out/corpus-101
```

Analyse it. Only the explicit `--input` files are read; repeat `--input` for more files:

```bash
.venv/bin/p08-trace analyse --input out/corpus-101/inputs/events.json.gz --output out/analysis-101
```

Analyse the hand-typed fixture set and explain one event:

```bash
.venv/bin/p08-trace analyse --input tests/fixtures/handwritten/activity.jsonl --input tests/fixtures/handwritten/more-records.json --output out/handwritten
```

```bash
.venv/bin/p08-trace explain --analysis out/handwritten --event hw-a2
```

Run the whole experiment (21 conditions, 17 robustness cases and a scale check) and then check the run independently:

```bash
.venv/bin/p08-trace evaluate --suite lab/scenarios/suite-v2.json --output out/evaluation-001
```

```bash
.venv/bin/p08-trace check-evidence --evidence out/evaluation-001 --output out/check-001.json --contract lab/contracts/contract-v2.json
```

Recheck the retained runs, each under the contract it was made under:

```bash
.venv/bin/p08-trace check-evidence --evidence evidence/2026-11-03-r2 --output out/check-r2.json --contract lab/contracts/contract-v2.json
```

```bash
.venv/bin/p08-trace check-evidence --evidence evidence/2026-11-03-r1 --output out/check-r1.json --contract lab/contracts/contract-v1.json
```

Reproduce the review cases (before and after outputs are kept in `evidence/2026-11-03-review-probes`):

```bash
.venv/bin/python scripts/review_probes.py --bin .venv/bin --output out/probes
```

Run the tests:

```bash
.venv/bin/python -m pytest tests
```

Output folders must not exist yet. Results are written to a temp folder next to the target and renamed into place when complete.

Exit codes: `0` the command did its job (unresolved links are a normal result), `1` an evaluation or check found something wrong, `2` an input, limit or execution problem stopped it.

## What goes in and what comes out

Accepted inputs: a JSON object with a `Records` array, a single event object, or JSONL with one event per line, each optionally gzipped. CloudTrail `lookup-events` output and CloudTrail Lake exports are rejected with `unsupported_carrier`, since there is no adapter for them yet.

`analysis.json` is the real output. `report.md` is a readable view of it: one supported chain and one unresolved case drawn as Mermaid graphs, counts, unresolved reasons and the inputs. Relationship categories are `DIRECT_FIELD`, `EXACT_KEY_JOIN`, `CANDIDATE_ONLY`, `CONFLICTED` and `UNRESOLVED`. Event times in the output are canonical UTC text for display. The tool itself orders and compares exact instants, so do not sort the text.

## Limitations

- The supplied files are taken as they are. The tool does not authenticate AWS origin, check digest files or prove the logs are complete.
- A credential group is a recorded key in one account, not a person. An IAMUser parent is the recorded `(accountId, principalId)`, not whoever was typing. A caller record with an ARN but no principalId only gets candidates.
- Only `sts:AssumeRole` issuance is linked. Other STS issuing calls are counted and reported as `issuance_api_outside_profile`.
- Only the commercial `aws` partition ARN forms are parsed.
- On Windows only the unit tests and an installed-CLI smoke run are checked in CI (windows-2022, Python 3.13.17). The integration tests and the full experiment run on Linux.

## Layout

`src/p08_trace` is the analyser and CLI. `src/p08_lab` holds the renderer, perturbations, baseline and evaluator. `src/p08_check` is the independent checker. `lab/` has the scenario ledgers, expectations, robustness cases, contract and field map. `evidence/` holds the retained measured runs. See [DESIGN.md](DESIGN.md) for how it works and [HANDOFF.md](HANDOFF.md) for the current state.
