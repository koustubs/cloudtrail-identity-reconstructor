# Design

Profile `cloudtrail-role-links/v1`, analysis schema `p08-trace/analysis/v2` (tool 0.2.0). The field map with doc sources is in `lab/schema-notes/field-map.md`. What changed from the first version (schema v1, tool 0.1.0) after the 2026-11-03 review is listed at the end.

## Pipeline

1. **Acquire** (`acquire.py`). Each explicit input is read once, hashed (SHA-256) and parsed from the same bytes. A stat before and after the read catches a file changing under us. Gzip is detected by magic bytes, and both the compressed and decompressed hashes are recorded. The carrier is detected from the content: a `Records` wrapper, a single event, or JSONL. A file that fails (bad gzip, truncated, over a limit, unsupported carrier) contributes no records at all, and the dataset is marked `incomplete`.
2. **Normalise** (`model.py`). Required fields are `eventVersion` (major must be 1), `eventID`, `eventTime` (timezone-aware ISO 8601), `eventSource`, `eventName` and an object `userIdentity` with a string `type`. A record missing any of them is rejected with its location. Optional fields keep one of five states: value, absent, null, empty or wrong_type. Only a value counts as evidence. Times are covered in their own section below.
3. **Index**. Occurrences with the same `eventID` and the same canonical content hash are one event. The same `eventID` with different content (or with a rejected copy) is a conflict: all variants are kept and none of them supports a link.
4. **Link** (`rules.py`). Rules R1 to R6, described below. Every pass runs over the whole indexed set, so file order does not matter, and all ids are content hashes.

## Entities

| entity | identity | notes |
| --- | --- | --- |
| occurrence | input hash plus `/Records/N` pointer or JSONL line and byte offset | offsets are into the decompressed bytes |
| event | `eventID` plus canonical hash | canonical form sorts keys and keeps arrays, null and absent fields |
| credential group | `(userIdentity.accountId, userIdentity.accessKeyId)` for `AssumedRole` only | exact strings, prefixes never read |
| issuance action | the `AssumeRole` records sharing one `sharedEventID`, or a single record without one | the views must agree on every request and response value they both carry |
| principal | recorded IAMUser `(userIdentity.accountId, userIdentity.principalId)` | ARNs and user names seen with it are kept as names, not identity; not a person |

There is no shared "unknown" node. An event without a usable key gets its own unresolved entry with its own candidate set.

## Rules

- **R1 group.** AssumedRole events with a non-empty account and key and an equal tuple form one group. The cited fields are `/userIdentity/type`, `/userIdentity/accountId` and `/userIdentity/accessKeyId`. Inside a group the tool compares ARN, principal id, session issuer, creation date and source identity across members. It also checks each member on its own: ARN account against group account, issuer role name against ARN role name, principal id session against ARN session. Any disagreement is kept as an inconsistency on the group. A key seen in two accounts makes two groups plus a note.
- **R2 origin.** A group gets an `EXACT_KEY_JOIN` origin only when all of the following hold:
  - A successful `sts.amazonaws.com` `AssumeRole` recorded the same issued key at `/responseElements/credentials/accessKeyId`.
  - The target account from `roleArn` and/or `assumedRoleUser.arn` is the group account, and the two agree with each other and with `roleSessionName`.
  - No member contradicts the response ARN, the request roleArn, the assumedRoleId or the request source identity.
  - No member is timed before the issuance, or after a parsed expiration.
  - The group has no inconsistencies.

  AssumeRole records with the same `sharedEventID` are first put together as the views of one action. They are compared on roleArn, roleSessionName, request sourceIdentity, issued key, expiration, assumedRoleUser ARN and id, eventTime (as an instant) and errorCode (absent means success). A value one view leaves out is not a conflict. Two different values are: the action becomes `view_conflict`, gets no origin or parent link, and any group whose key one of its views claims is `CONFLICTED view_conflict`. Identity and recipient fields are not compared, because the caller and owner views legitimately differ there. When the views agree, the corroboration checks above use the values from all views, so the result does not depend on which view sorts first. Two separate actions for the same tuple give `CONFLICTED competing_issuances`. Nothing is picked by time or file order.
- **R3 parent.** The parent of an action comes from the caller fields of its own record. For an AssumedRole caller that is the `(accountId, accessKeyId)` of `userIdentity`, never the response key. For an IAMUser caller it is `(accountId, principalId)`. IAM gives a recreated user a new unique id even under the same name, and keeps the id when a user is renamed, so the ARN is only a name. The rules for IAMUser callers:
  - The parent link cites type, account, principalId and the ARN when present. The principal node lists every ARN and user name seen with that id, and the records it came from.
  - An ARN whose account differs from `accountId`, an ARN that is not an IAM user ARN, or a `userName` that differs from the ARN name gives `CONFLICTED caller_identity_conflict`. So does an owner-side `AWSAccount` view whose principalId differs from the caller view.
  - An IAMUser record with an ARN but no principalId gets no parent link. Its parent is `CANDIDATE_ONLY principal_id_missing`, with the principal nodes in the same account that were seen with that ARN as candidates, or `UNRESOLVED` when there are none. A note `arn_used_by_several_principal_ids` lists ARNs that more than one recorded id used.

  An owner-side `AWSAccount` view does not name a caller, so the parent comes only from a caller view. Callers that disagree across views give `CONFLICTED context_conflict`.
- **R4 survival.** A group with no observed issuance keeps its members and gets `UNRESOLVED no_observed_issuance`.
- **R5 candidates.** Candidates narrow possible origins and never become joins. For a group, the candidates are keyless issuances (key missing from the response) with a compatible account, role ARN and session name, timed no later than the group's first event. For an event with no usable key, any compatible action can be a candidate. Sets are capped at 100 and flagged when truncated.
- **R6 views.** Different `eventID`s are never merged. `sharedEventID` is only used to tie views of one issuance, and those views must agree as described in R2. `recipientAccountId` is never used as the caller account.

Chains are followed from a group up through exact origins and direct parents. A chain is `complete` when it reaches an IAMUser within two hops. Otherwise it stops with a reason, for example `origin UNRESOLVED no_observed_issuance` or `beyond_profile_depth`.

## Unresolved reasons

`no_observed_issuance`, `issued_key_missing`, `activity_key_missing`, `target_account_missing`, `context_conflict`, `competing_issuances`, `record_conflict`, `view_conflict`, `issuance_api_outside_profile`, `failed_request`, `unsupported_identity_type`, `caller_identity_incomplete`, `caller_identity_conflict`, `principal_id_missing`. There are no confidence scores.

## Time

- Every time is parsed into an exact instant, nanoseconds since 1970 in UTC, and all ordering uses that number: activity against issuance, activity against expiration, candidate timing, group first and last seen, the analysis window and timestamp ties. Equal instants written differently (offsets, `.5` against `.500000000`) compare equal.
- Up to nine fractional digits are accepted and kept. Ten or more is `invalid_time`.
- The `event_time` text in the output is the canonical UTC form: whole seconds end in `Z`, otherwise the fraction is written without trailing zeros. It is for display only and is not sortable as text. `event_time_raw` keeps the supplied value.
- A required `eventTime` that falls outside years 1 to 9999 once converted to UTC (for example `0001-01-01T00:00:00+01:00`) is rejected as `time_out_of_range`, with its location. The rest of the file is kept and the dataset is `partial`, exit 0, like any other rejected record.
- An optional `creationDate` or `expiration` that cannot be used gives a note on the event (`creation_date_unparsed`, `creation_date_out_of_range`, `expiration_unparsed_no_timezone`, `expiration_out_of_range`). The record is kept and that value is treated as unavailable. The origin link lists `activity_within_expiration` under `unavailable` when no view has a usable expiration.

## Limits

Defaults are 32 MiB decompressed per file, 128 MiB in total, 2 MiB per event or JSONL line, JSON depth 64, 25,000 occurrences, 100 candidates and 1,000 listed diagnostics (the rest are counted). A `Records` file is parsed in memory, within that 32 MiB bound. All indexes grow with the number of events, so the tool is not constant-memory. Hitting a file or total limit makes the dataset `incomplete` and the exit code 2.

## Experiment components

| component | reads | does not |
| --- | --- | --- |
| renderer (`p08_lab/render.py`) | a ledger and a seed | ask the analyser anything; it writes `inputs/` and `truth/` as separate folders |
| analyser (`p08_trace`) | the explicit input files only | read folders, truth, ledgers or file names as decisions |
| evaluator (`p08_lab/evaluate.py`) | ledgers, manifests and `analysis.json` | call analyser functions; it runs `python -m p08_trace analyse` as a subprocess |
| checker (`p08_check`) | the retained run folder | import `p08_trace` or `p08_lab` (a test checks the imports) |

Besides the hashes, contract pins and metric recomputation, the checker reads the cited raw records and checks:
- Each cited value matches its record.
- Every principal node's account, principalId, ARNs and user names are exactly what its listed records show, and one recorded identity is one node.
- A parent link from a principal cites exactly type, account, principalId and ARN from one of the action's views.
- Each action's parent field has exactly one matching link.
- Every chain edge exists and every complete chain starts at a principal.

For schema v1 runs, it checks the node's account, ARN and principalId against the cited caller record instead.

The baseline groups AssumedRole events by `(userIdentity.accountId, userIdentity.arn)`, taken from the normalised events in `analysis.json`. Both methods are therefore scored on exactly the same events.

## Metric definitions (metrics-v2)

All of these are computed from the ledger truth, the perturbation manifest and `analysis.json`.

- **Items** are retained events whose identity is AssumedRole, meaning rendered and not removed by the manifest.
- **Grouping** counts pairs from a contingency table between the predicted group and the true credential. Correct pairs, false-merge pairs and false-split pairs are kept separately. An event with no group counts as a singleton. Coverage is the share of items placed in a group.
- **Origin edges** run from each session credential to its true issuance. An edge is eligible when at least one item uses the credential and at least one record of the issuance survived. Edges that lost an endpoint are counted as `lost_*`, outside the denominator. A predicted exact link is a TP only when all members of the group use that credential and the action's views are that issuance. Recall is matched eligible edges over eligible edges.
- **Parent edges** run from each successful issuance to its true caller. An edge is eligible only when a caller view of the issuance survived. A predicted principal parent maps to a ledger user by recorded account plus principal id. metrics-v1 mapped users by ARN, which gave the same answers on the v1 ledgers because none of them reuses or renames a user. A missing principalId or a contradicting caller ARN does not make an edge ineligible, so those cases count as false negatives (s7 has three on purpose).
- **Visible-activity coverage** is the share of items whose credential has a true origin in the ledger and which got the correct exact origin.
- **Observable-case recovery** is the same, restricted to items whose linking evidence survived. That means the item's own key, a successful issuance record with its issued key, no conflicting copy and no declared contradiction. Eligibility is decided from the ledger and the manifest, never from the analyser output.
- **Full chain** means the predicted chain equals the true chain all the way to the user. The observable version also needs every issuance on the path to keep its caller view and its caller key.
- An empty denominator is `not_applicable`. Pooled values are summed counts, not averages.

## Changes after the 2026-11-03 review

The review found five defects that the v1 tests, the 114 evaluator assertions and the 319 checker checks all missed:

1. IAMUser parents were keyed by ARN. A recreated user with the same name merged into the old one, and a rename split one user into two.
2. Issuance views with one sharedEventID were compared without the returned assumedRoleId or the expiration, and corroboration used only the first view by event id. Whether a disagreeing view mattered depended on how event ids sorted.
3. Times were compared as text. `12:00:00Z` sorts after `12:00:00.500000Z`, so some activity looked earlier than it was and some looked later. Fractions past six digits were dropped.
4. The checker confirmed an IAMUser parent was cited from an IAMUser record, but never compared the principal node's account, ARN or principal id with that record. The lab oracle also mapped users by ARN.
5. A timezone offset that pushed a time past year 1 or 9999 raised `OverflowError` and the run crashed with no output.

Each one now has tests that failed on the reviewed code (`evidence/2026-11-03-review-probes`). The v1 ledgers, expectations, contract and run are unchanged. suite-v2 adds s7 to s9 for these cases.
