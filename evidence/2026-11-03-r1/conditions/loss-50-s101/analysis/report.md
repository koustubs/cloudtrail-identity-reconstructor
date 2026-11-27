# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.1.0, source commit `ecd7ded2f48026caca51810c9031b1723c066a53`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-07T00:14:20Z to 2026-08-01T16:56:50Z.

## A supported chain
Credential group `g-18158dc91e62827f` traces back 1 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser arn:aws:iam::000092940889:user/bob-6x15"]
  n1["AssumeRole reader-judj / nightly-ospe at 2026-01-07T00:14:20Z #40;9aa4a004-e376-01c1-7d03-a91f64a7dc99#41;"]
  n2["credential ASIA7DC68J0J6UKHDXGX in 000092940889 #40;arn:aws:sts::000092940889:assumed-role/reader-judj/nightly-ospe#41;"]
  n0 --> n1
  n1 --> n2
```

| from | to | rule | category | cited fields |
| --- | --- | --- | --- | --- |
| IAMUser arn:aws:iam::000092940889:use... | AssumeRole reader-judj / nightly-ospe... | R3 | DIRECT_FIELD | 9aa4a004-e3... /userIdentity/type; 9aa4a004-e3... /userIdentity/accountId; 9aa4a004-e3... /userIdentity/arn |
| AssumeRole reader-judj / nightly-ospe... | credential ASIA7DC68J0J6UKHDXGX in 00... | R2 | EXACT_KEY_JOIN | 9aa4a004-e3... /responseElements/credentials/accessKeyId; 9aa4a004-e3... /responseElements/assumedRoleUser/arn; 9aa4a004-e3... /requestParameters/roleArn; 77d2031b-e7... /userIdentity/accountId; 77d2031b-e7... /userIdentity/accessKeyId |

## An unresolved case
`a1208fcb-7bf9-c941-8a98-ddd7fcd2bd38` (event_credential) is **CANDIDATE_ONLY** because `activity_key_missing`. Candidates are drawn dashed and are not joins.

```mermaid
flowchart LR
  n0["ListBuckets a1208fcb-7bf9-c941-8a98-ddd7fcd2bd38"]
  n1["AssumeRole audit-7wa1 / audit-a-9kwx at 2026-03-03T01:41:28Z #40;ef79bbfe-c839-2dbf-1dad-e96abd7ef16e#41;"]
  n1 -.-> n0
```

## Counts
| count | value |
| --- | --- |
| input\_files\_supplied | 6 |
| input\_files\_read | 6 |
| input\_files\_duplicate | 0 |
| input\_files\_failed | 0 |
| occurrences | 27 |
| accepted\_occurrences | 27 |
| duplicate\_occurrences | 1 |
| unique\_events | 26 |
| conflicted\_event\_ids | 0 |
| conflict\_variants | 0 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | AssumedRole=21, IAMUser=5 |
| supported\_activity\_events | 21 |
| unsupported\_identity\_events | 5 |
| activity\_without\_usable\_key | 2 |
| credential\_groups | 11 |
| issuance\_records | issued=4, issued\_key\_missing=1 |
| issuance\_actions | 5 |
| exact\_origin\_links | 4 |
| conflicted\_origins | 0 |
| candidate\_only\_origins | 0 |
| unresolved\_origins | 7 |
| parent\_links | 5 |
| complete\_chains | 4 |
| two\_hop\_chains | 0 |
| unresolved\_items | 10 |
| events\_sharing\_a\_timestamp | 0 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| event_credential | CANDIDATE_ONLY | activity\_key\_missing | 2 |
| group_origin | UNRESOLVED | no\_observed\_issuance | 7 |
| issued_credential | UNRESOLVED | issued\_key\_missing | 1 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| events-s1.json | ok | records | `b303ad7d1d33c0fb` | 3 |
| events-s2.json | ok | records | `8d7d3a9720332ba1` | 4 |
| events-s3.json | ok | records | `3f23d93d488f63d2` | 4 |
| events-s4.json | ok | records | `2153d80e89febe3a` | 5 |
| events-s5.json | ok | records | `515ec93d87846842` | 5 |
| events-s6.json | ok | records | `1a68602e474afb4c` | 6 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
