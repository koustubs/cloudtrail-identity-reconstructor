# Results

**Data origin:** every number below comes from synthetic CloudTrail-shaped records rendered from the ledgers in `lab/scenarios`. Nothing here was produced by AWS, and no genuine export was tested. The records are realistic in structure but every value is made up.

There are two measured runs:

- `evidence/2026-11-03-r2` is the current one: tool 0.2.0, suite-v2, contract-v2, made after the 2026-11-03 review fixes.
- `evidence/2026-11-03-r1` is the first one: tool 0.1.0, suite-v1, contract-v1. It is kept unchanged as the historical result, see the end of this file.

## Run r2 (current)

Measured on 2026-11-03 from commit `972efec3a71a6800f6dcbf8f783fc730250f5550` (clean tree) under `lab/contracts/contract-v2.json`. The independent check is in `evidence/2026-11-03-r2-check.json`.

Environment: same machine and toolchain as r1 (Ubuntu 24.04.5, x86_64, Python 3.13.18, the same hash locks).

suite-v2 is suite-v1 plus three new ledgers. s1 to s6 and their expectations are copied unchanged.

- **s7, user lifecycle.** A user deleted and recreated under the same name, a renamed user, two callers whose records have no principalId, and a caller ARN in the wrong account.
- **s8, issuance views.** Cross-account issuances seen from both accounts, where the owner view agrees, leaves out the key or the expiration, or disagrees on assumedRoleId, expiration or issued key.
- **s9, time.** A half-second gap either side of an issuance, a `+05:30` issuance, a `-03:00` activity, and keyless issuances 0.25 s and 0.5 s either side of the activity.

drop-field also removes the principalId from s7 `i1`. The rendered suite has 98 eventIDs.

| item | count | result |
| --- | --- | --- |
| pytest at the measured commit (100 unit, 27 integration) | 127 | 127 passed, 0 skipped, 0 failed |
| suite conditions | 21 | all exit 0 |
| robustness cases (cases-v1 plus 5 new time cases) | 17 | all match their hand-written outcome |
| evaluator assertions | 184 | 184 passed |
| independent checker checks | 384 | 384 passed |
| scale check | 1 run, 18,450 records | complete |

### Complete condition, per scenario

Pairs are pairwise grouping counts. Origin and parent are tp/fp/fn over eligible edges.

| scenario | main correct/merge/split pairs | baseline correct/merge/split | origin tp/fp/fn | parent tp/fp/fn | visible cov | observable rec |
| --- | --- | --- | --- | --- | --- | --- |
| S1 | 15/0/0 | 15/0/0 | 1/0/0 | 1/0/0 | 6/6 | 6/6 |
| S2 | 6/0/0 | 6/9/0 | 2/0/0 | 2/0/0 | 6/6 | 6/6 |
| S3 | 3/0/0 | 3/12/0 | 2/0/0 | 2/0/0 | 4/6 | 4/4 |
| S4 | 8/0/0 | 8/8/0 | 3/0/0 | 3/0/0 | 8/8 | 8/8 |
| S5 | 1/0/6 | 7/0/0 | 1/0/1 | 2/0/0 | 1/6 | 1/1 |
| S6 | 4/0/3 | 4/0/3 | 1/0/1 | 2/0/0 | 3/6 | 3/3 |
| S7 user lifecycle | 0/0/0 | 0/0/0 | 8/0/0 | 5/0/3 | 8/8 | 8/8 |
| S8 issuance views | 0/0/0 | 0/0/0 | 3/0/3 | 3/0/3 | 3/6 | 3/3 |
| S9 time | 1/0/0 | 1/1/0 | 2/0/3 | 5/0/0 | 3/6 | 3/3 |

S1 to S6 are the same as in r1. In S7, `i1` and `i2` have the same caller ARN but different principal ids, and they get two different parents. `i3` and `i4` were called before and after a rename and share one principal node with two ARNs. The three parent misses are the ones the ledger breaks on purpose:

- `i6` and `i7` have no principalId, so they get `CANDIDATE_ONLY principal_id_missing`. For `i7` the candidates are both users who had that ARN.
- `i8` has an ARN in the wrong account, so it gets `CONFLICTED caller_identity_conflict`.

In S8, the three disagreeing owner views make their groups `CONFLICTED view_conflict`, and those issuances have no parent link. The owner view that only leaves a value out still gives an exact origin with both views.

In S9:
- the half-second-after activity links exactly
- the half-second-before activity is `CONFLICTED`
- the offset issuance links exactly
- the activity at t=300 gets only the keyless issuance at 299.75 as a candidate, not the one at 300.5

The baseline merge in S9 is the two `night` sessions.

### All conditions, pooled

`removed` counts whole events taken out by the manifest, issuance/activity.

| condition | removed iss/act | main P | main R | main cov | main merges | base P | base merges | origin tp/fp/fn | parent tp/fp/fn | visible cov | observable rec | full chain obs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| complete | 0/0 | 1.0 | 0.81 | 0.93 | 0 | 0.59 | 30 | 23/0/8 | 25/0/6 | 42/58 | 42/42 | 39/42 |
| shuffled x3 | 0/0 | 1.0 | 0.81 | 0.93 | 0 | 0.59 | 30 | 23/0/8 | 25/0/6 | 42/58 | 42/42 | 39/42 |
| duplicated x3 | 0/0 | 1.0 | 0.81 | 0.93 | 0 | 0.59 | 30 | 23/0/8 | 25/0/6 | 42/58 | 42/42 | 39/42 |
| relabel x3 | 0/0 | 1.0 | 0.81 | 0.93 | 0 | 0.59 | 30 | 23/0/8 | 25/0/6 | 42/58 | 42/42 | 39/42 |
| loss-10 s101 | 4/7 | 1.0 | 0.78 | 0.92 | 0 | 0.61 | 22 | 21/0/6 | 24/0/5 | 35/51 | 34/34 | 31/34 |
| loss-10 s202 | 4/7 | 1.0 | 0.82 | 0.94 | 0 | 0.57 | 23 | 18/0/9 | 22/0/5 | 32/51 | 32/33 | 26/28 |
| loss-10 s303 | 5/6 | 1.0 | 0.77 | 0.92 | 0 | 0.58 | 24 | 21/0/6 | 23/0/4 | 35/53 | 34/34 | 32/34 |
| loss-30 s101 | 13/15 | 1.0 | 0.83 | 0.95 | 0 | 0.54 | 17 | 15/0/4 | 17/0/3 | 22/42 | 21/21 | 19/20 |
| loss-30 s202 | 13/15 | 1.0 | 0.73 | 0.91 | 0 | 0.57 | 21 | 11/0/5 | 16/0/5 | 16/43 | 16/16 | 12/13 |
| loss-30 s303 | 12/16 | 1.0 | 0.71 | 0.91 | 0 | 0.62 | 16 | 12/0/6 | 18/0/4 | 18/42 | 16/16 | 12/13 |
| loss-50 s101 | 23/27 | 1.0 | 0.77 | 0.94 | 0 | 0.57 | 10 | 7/0/1 | 12/0/2 | 11/31 | 10/10 | 10/10 |
| loss-50 s202 | 22/28 | 1.0 | 0.75 | 0.90 | 0 | 0.43 | 13 | 7/0/2 | 10/0/2 | 9/31 | 8/8 | 2/3 |
| loss-50 s303 | 24/26 | 1.0 | 0.62 | 0.88 | 0 | 0.58 | 8 | 6/0/2 | 9/0/3 | 9/33 | 9/10 | 6/7 |
| drop-issuance | 2/0 | 1.0 | 0.80 | 0.93 | 0 | 0.59 | 30 | 21/0/8 | 23/0/6 | 31/57 | 31/31 | 28/31 |
| drop-field | 0/0 | 1.0 | 0.70 | 0.90 | 0 | 0.59 | 30 | 22/0/9 | 24/0/7 | 34/58 | 34/34 | 30/34 |

Exact per-condition values (unrounded) are in `evidence/2026-11-03-r2/metrics.json`.

### Observations

- No condition produced a false merge, a wrong origin link or a wrong parent link with the evidence method. fp was 0 for origin and parent edges in every condition.
- Shuffling, mixed carriers, duplicate copies and relabelling left the relationships (or the logical results, for relabel) identical to the complete condition. That includes the S8 view conflicts. In the reviewed code those depended on how the random event ids sorted.
- Observable recovery is not 100% in two loss conditions: 32/33 at loss-10 s202 and 9/10 at loss-50 s303. Both are S8 `v4`. Loss removed the caller view of `i4` and kept only the owner view, which has no issued key by design, so the tool correctly gives `CANDIDATE_ONLY issued_key_missing`. The metric counts the case as observable because its rules know about removed events and keys declared missing for a whole event, but not about a key missing from only one view. That is a gap in the metric definition, not a wrong link. I am reporting it as measured rather than changing the definition after the run.
- Full chain observable is 39/42 on complete data. The three misses are S7 `c6`, `c7` and `c8`, whose chains stop on purpose at a missing principalId or a contradicting caller ARN. The metric counts them as observable because it looks only at keys, not at the caller identity fields, so they show up as misses and not as wrong chains.
- In drop-field, s7 `i1` loses its principalId. Its only candidate is then the recreated user `bob-new`, which is the wrong person, and the tool still makes no link. This is the case the ARN-only rule is for.
- Missing evidence lowered coverage and did not produce wrong links in these scenarios. That is a statement about these nine ledgers, not about CloudTrail in general.

### Scale check

The scale-v1 spec is unchanged: 18,450 records in 4 gzip files. One analyse run took **4.69 s wall time** with a peak RSS of **182,408 KiB** (`ru_maxrss` of the child). The `tracemalloc` peak was 161,826,142 bytes. That is about 9 MiB more RSS than r1 (172,860 KiB). It is still one run on one machine with synthetic data, so it says nothing about production throughput. The result was 450 groups, 450/0/0 origin edges, 0 false merges for the main method and 1,599,645 for the baseline.

### Changes made after looking at development runs (v2)

The ledgers and expectations were committed (`bc55e5d`) before the fixed analyser was run on them. Three things were then changed after development runs under `out/`, before the measured run:

1. **Renderer bug.** The `owner_view: expiration different` option only changed the text when the seconds were `:00`, so the relabel seeds rendered two agreeing views for S8 `i3`. It was found because relabel no longer matched complete. Fixed in the renderer; the ledger did not change.
2. **Wrong hand expectation.** The S9 baseline false-merge count was written as 0, but `c4` and `c5` share the session label `night` on purpose, so the label baseline merges their two events: 1 pair. This was my reasoning error about the baseline, not an analyser result. expectations-v2 and contract-v2 were rewritten (`06a381a`). The note is kept in the expectations file.
3. **Analyser citation.** For S8 `i4`, where the owner view has no issued key, the origin link cited that missing key as `null`. The checker failed it. The analyser now cites only views that carry the key, and the checker accepts a view without a key as long as one view cites it (`972efec`). The relationships did not change.

## Review reproduction, before and after

`scripts/review_probes.py` builds small records for each finding, runs the installed CLI on them, and for F4 tampers with a fresh suite-v1 evaluation and rewrites its manifest. The outputs are in `evidence/2026-11-03-review-probes`:
- `before.json` is from the reviewed code (installed from `ecd7ded`; the reviewed main `9cada19` has the same analyser source).
- `after.json` is from `972efec`.
- `review-tests.txt` has the new regression test file run against both: 28 failed and 6 passed before, 34 passed after. The 6 that passed before are control cases that worked then too.

| case | before (0.1.0) | after (0.2.0) |
| --- | --- | --- |
| F1 same ARN, two principal ids | 1 principal, both actions share it | 2 principals |
| F1 rename, same principal id | 2 principals | 1 principal with both ARNs |
| F2 owner view assumedRoleId differs, matching view sorts first | EXACT_KEY_JOIN | CONFLICTED view_conflict |
| F2 same, contradicting view sorts first | CONFLICTED context_conflict | CONFLICTED view_conflict |
| F2 owner view expiration differs | EXACT_KEY_JOIN | CONFLICTED view_conflict |
| F2 owner view issued key differs | EXACT_KEY_JOIN | CONFLICTED view_conflict |
| F3 activity 0.5 s after issuance | CONFLICTED | EXACT_KEY_JOIN |
| F3 activity 0.5 s before issuance | EXACT_KEY_JOIN | CONFLICTED |
| F3 keyless issuance 0.5 s after the activity | CANDIDATE_ONLY | UNRESOLVED |
| F3 window first event of 12:00:00Z and 12:00:00.250Z | 12:00:00.250000Z | 12:00:00Z |
| F3 7 fractional digits | truncated to 6 | kept |
| F4 forged principal account and id, manifest rewritten | 319 of 319 passed, exit 0 | 352 of 361, exit 1 |
| F4 forged ARN | caught only because the truth mapping used the ARN (metrics, expectations) | caught by the principal binding checks |
| F4 parent link moved to a group | caught by cited fields and metrics | also caught by the structure check |
| F5 `0001-01-01T00:00:00+01:00` eventTime | exit 1, traceback, no output | exit 0, partial, `time_out_of_range`, valid record kept |
| F5 `9999-12-31T23:59:59-01:00` eventTime | exit 1, traceback, no output | exit 0, partial, `time_out_of_range`, valid record kept |

## Run r1 (historical, tool 0.1.0)

Measured on 2026-11-03 from commit `ecd7ded2f48026caca51810c9031b1723c066a53` (clean tree) under `lab/contracts/contract-v1.json`. The original check is `evidence/2026-11-03-r1-check.json`. Nothing in `evidence/2026-11-03-r1/` was changed.

The stronger 0.2.0 checker was run on it again under contract-v1 (`evidence/2026-11-03-r1-recheck.json`): **361 of 361 checks passed**. These checks cover principal binding, parent and action agreement, and chain endpoints. For schema v1 the principal check compares the node's account, ARN and principalId with the cited caller record. No historical inconsistency was found.

The fixed code was also run on suite-v1 from the measured commit `972efec` (not retained, CI does the same on every push). It passed 114 of 114 assertions and 361 of 361 checks. Every metric and every relationship matched r1, apart from the principal node ids, which are now keyed by principal id. So the v1 numbers below still stand. The v1 scenarios never had a reused or renamed user, disagreeing views or sub-second times, so the defects did not show there.

### Environment

Ubuntu 24.04.5 LTS, x86_64, 4 vCPU, 15 GiB RAM, Linux 6.18. Python 3.13.18 (CPython). Tools from the hash locks: setuptools 84.2.1, pytest 9.2.0, pluggy 1.7.0, iniconfig 2.3.1, packaging 26.3, pygments 2.21.0, pip 26.2.2 in the venv. The runtime has no third-party dependencies.

### What ran

| item | count | result |
| --- | --- | --- |
| pytest at the measured commit (56 unit, 16 integration) | 72 | 72 passed, 0 skipped, 0 failed |
| pytest at the final commit, adds the README command test | 73 | 73 passed, 0 skipped, 0 failed |
| suite conditions | 21 | all exit 0 |
| robustness cases | 12 | all match their hand-written outcome |
| evaluator assertions | 114 | 114 passed |
| independent checker checks | 319 | 319 passed |
| scale check | 1 run, 18,450 records | complete |

The 21 conditions are: complete, shuffled x3 seeds, duplicated x3, event loss at 10/30/50% x3 seeds each (9), drop-issuance, drop-field and relabel x3. CI ran after the repo was created (see HANDOFF.md). Every job passed: unit tests on Python 3.12.15 and 3.13.18, the experiment job on 3.13.17 (17 integration tests, the full suite with 114 assertions, and 319 of 319 checks on both its own run and the retained `2026-11-03-r1`), and the Windows smoke job on 3.13.17.

### Complete condition, per scenario

Pairs are pairwise grouping counts. Origin is tp/fp/fn over eligible edges.

| scenario | main correct/merge/split pairs | baseline correct/merge/split | origin tp/fp/fn | visible cov | observable rec |
| --- | --- | --- | --- | --- | --- |
| S1 single session, 3 Regions, role path | 15/0/0 | 15/0/0 | 1/0/0 | 6/6 | 6/6 |
| S2 overlapping sessions, same label | 6/0/0 | 6/9/0 | 2/0/0 | 6/6 | 6/6 |
| S3 sequential sessions, same label and context | 3/0/0 | 3/12/0 | 2/0/0 (1 issuance not collected) | 4/6 | 4/4 |
| S4 two-hop chain plus look-alike session | 8/0/0 | 8/8/0 | 3/0/0 | 8/8 | 8/8 |
| S5 missing keys, keyless issuance, failed calls | 1/0/6 | 7/0/0 | 1/0/1 | 1/6 | 1/1 |
| S6 duplicates, two account views, conflict, contradiction | 4/0/3 | 4/0/3 | 1/0/1 | 3/6 | 3/3 |

The baseline wins on S5. There, three events have no key at all, but they still carry the session ARN, so a label match happens to be right. On S2, S3 and S4 the same label match merges sessions that are really separate (29 wrong pairs in total). The evidence method leaves the keyless events unresolved, each with a candidate set of one (`i1`), and does not join them.

### All conditions, pooled

`removed` counts whole events taken out by the manifest, issuance/activity, out of 53 rendered eventIDs.

| condition | removed iss/act | main P | main R | main cov | main merges | base P | base merges | origin tp/fp/fn | visible cov | observable rec | full chain obs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| complete | 0/0 | 1.0 | 0.80 | 0.90 | 0 | 0.60 | 29 | 10/0/2 | 28/38 | 28/28 | 28/28 |
| shuffled x3 | 0/0 | 1.0 | 0.80 | 0.90 | 0 | 0.60 | 29 | 10/0/2 | 28/38 | 28/28 | 28/28 |
| duplicated x3 | 0/0 | 1.0 | 0.80 | 0.90 | 0 | 0.60 | 29 | 10/0/2 | 28/38 | 28/28 | 28/28 |
| relabel x3 | 0/0 | 1.0 | 0.80 | 0.90 | 0 | 0.60 | 29 | 10/0/2 | 28/38 | 28/28 | 28/28 |
| loss-10 s101 | 2/4 | 1.0 | 0.77 | 0.89 | 0 | 0.60 | 22 | 9/0/2 | 22/34 | 22/22 | 22/22 |
| loss-10 s202 | 1/5 | 1.0 | 0.82 | 0.91 | 0 | 0.58 | 22 | 9/0/2 | 23/33 | 23/23 | 19/19 |
| loss-10 s303 | 1/5 | 1.0 | 0.76 | 0.88 | 0 | 0.58 | 23 | 9/0/2 | 22/34 | 22/22 | 22/22 |
| loss-30 s101 | 4/11 | 1.0 | 0.83 | 0.93 | 0 | 0.54 | 17 | 6/0/1 | 13/26 | 13/13 | 13/13 |
| loss-30 s202 | 8/7 | 1.0 | 0.73 | 0.88 | 0 | 0.58 | 20 | 5/0/1 | 10/31 | 10/10 | 7/7 |
| loss-30 s303 | 6/9 | 1.0 | 0.70 | 0.87 | 0 | 0.63 | 15 | 6/0/2 | 12/29 | 12/12 | 10/10 |
| loss-50 s101 | 10/17 | 1.0 | 0.75 | 0.90 | 0 | 0.55 | 10 | 4/0/0 | 8/21 | 8/8 | 8/8 |
| loss-50 s202 | 10/17 | 1.0 | 0.75 | 0.86 | 0 | 0.43 | 13 | 2/0/0 | 4/22 | 4/4 | n/a (0 eligible) |
| loss-50 s303 | 10/17 | 1.0 | 0.58 | 0.82 | 0 | 0.56 | 8 | 4/0/1 | 7/22 | 7/7 | 5/5 |
| drop-issuance | 2/0 | 1.0 | 0.80 | 0.89 | 0 | 0.59 | 29 | 8/0/2 | 17/37 | 17/17 | 17/17 |
| drop-field | 0/0 | 1.0 | 0.70 | 0.85 | 0 | 0.60 | 29 | 9/0/3 | 20/38 | 20/20 | 20/20 |

Exact per-condition values (unrounded) are in `evidence/2026-11-03-r1/metrics.json`.

### Observations

- No condition produced a false merge, a wrong origin link or a wrong parent link with the evidence method. Parent edges were 12/0/0 on complete data and fp stayed 0 everywhere.
- Shuffling records across three files, mixing carriers (gzip, JSONL, Records) and adding about 25% duplicate copies plus a repeated file left the relationships identical to the complete condition. The checker compares the canonical relationships of the actual runs. Duplicate occurrences went up (1 to 15 in duplicated-s101), and unique events stayed at 52: 53 rendered eventIDs, minus the one conflicted S6 copy.
- Relabelling (new names and session labels, key prefixes swapped so session keys start with `AKIA`) gave the same logical results.
- Missing evidence shows up as lower coverage, not wrong answers. Visible-activity coverage falls with loss (28/38 to 4/22 at worst), while observable-case recovery stays at 100%. This is expected by design and is not proof of anything general: it means the method recovers what the remaining records actually support on these scenarios.
- Some pooled grouping recall goes up under loss (0.83 at loss-30 s101 against 0.80 complete). This is a denominator effect: the keyless S5 events `k2` and `k3` were among the removed ones, which took S5 false splits from 6 to 1. It is not an improvement.
- `loss-50 s202` has no observable full chain left, so that value is `not_applicable` rather than 0 or 1.

### Scale check

The `scale-v1` spec (450 sessions, 40 calls each, 7 reused labels across 12 roles, every 5th session chained from the previous one) rendered 18,450 records into 4 gzip files: 1,348,146 bytes compressed and 18,158,590 bytes as JSON. One analyse run took **5.05 s wall time** with a peak RSS of **172,860 KiB**, measured as `ru_maxrss` of the child process. A separate in-process run had a `tracemalloc` peak of 153,061,118 bytes; that is Python allocations only, not RSS. The result was 450 groups and 450/0/0 origin edges. The baseline made 1,599,645 false-merge pairs because of the label reuse; the main method made 0. This is one run on one machine with synthetic data, so it says nothing about production throughput.

### Changes made after looking at development runs

These were found in dev runs under `out/` before contract-v1 was frozen and before the measured run. The ledgers and the hand-written expectations were not changed after Freeze A.

1. **Metric definition.** Parent and full-chain eligibility counted a chain as observable when only the role owner's `AWSAccount` view of a cross-account AssumeRole survived. That view does not name the caller, so the caller endpoint is really missing. The fix was to require a surviving caller view, and parent edges now also report `lost_caller_view`. The analyser was not changed.
2. **Metric hole.** Links from a group whose members map to more than one true credential were skipped by the per-scenario filter, so they could never count as false positives. Fixed, with a unit test that builds a mixed group by hand.
3. **Checker gaps found by its own tamper tests.** Extra members added to a group were not caught, and a crash in one check wiped the partial report. The checker now requires one cited R1 link per member and at most one group per event, and keeps the partial report when an exception happens.
4. **Hand count fix before freezing.** In `tests/fixtures/handwritten/expected.json` I first wrote 4 events sharing a timestamp. Counting again gave 2, and I fixed it before the analyser was run on those files.

### Limitations at the time

- Everything is synthetic. Doc examples were used for record structure only, and the archived AWS docs were checked because the live docs host was blocked.
- The scenarios are small (53 events in the suite), so the rates above describe these cases, not CloudTrail in general.
- Only AssumeRole issuance and two-hop chains are linked.
- Windows is covered only by the unit tests and one installed-CLI run.
