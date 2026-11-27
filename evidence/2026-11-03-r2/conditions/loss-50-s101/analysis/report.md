# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-07T00:14:20Z to 2026-08-01T16:56:50Z.

## A supported chain
Credential group `g-18158dc91e62827f` traces back 1 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser AIDAW31ENNE4TBIB8SPIQ in 000092940889 #40;arn:aws:iam::000092940889:user/bob-6x15#41;"]
  n1["AssumeRole reader-judj / nightly-ospe at 2026-01-07T00:14:20Z #40;9aa4a004-e376-01c1-7d03-a91f64a7dc99#41;"]
  n2["credential ASIA7DC68J0J6UKHDXGX in 000092940889 #40;arn:aws:sts::000092940889:assumed-role/reader-judj/nightly-ospe#41;"]
  n0 --> n1
  n1 --> n2
```

| from | to | rule | category | cited fields |
| --- | --- | --- | --- | --- |
| IAMUser AIDAW31ENNE4TBIB8SPIQ in 0000... | AssumeRole reader-judj / nightly-ospe... | R3 | DIRECT_FIELD | 9aa4a004-e3... /userIdentity/type; 9aa4a004-e3... /userIdentity/accountId; 9aa4a004-e3... /userIdentity/principalId; 9aa4a004-e3... /userIdentity/arn |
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
| input\_files\_supplied | 9 |
| input\_files\_read | 9 |
| input\_files\_duplicate | 0 |
| input\_files\_failed | 0 |
| occurrences | 49 |
| accepted\_occurrences | 49 |
| duplicate\_occurrences | 1 |
| unique\_events | 48 |
| conflicted\_event\_ids | 0 |
| conflict\_variants | 0 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | AWSAccount=3, AssumedRole=31, IAMUser=14 |
| supported\_activity\_events | 31 |
| unsupported\_identity\_events | 17 |
| activity\_without\_usable\_key | 2 |
| credential\_groups | 20 |
| issuance\_records | issued=12, issued\_key\_missing=3, view\_conflict=2 |
| issuance\_actions | 15 |
| exact\_origin\_links | 7 |
| conflicted\_origins | 0 |
| candidate\_only\_origins | 0 |
| unresolved\_origins | 13 |
| parent\_links | 12 |
| complete\_chains | 7 |
| two\_hop\_chains | 0 |
| unresolved\_items | 21 |
| events\_sharing\_a\_timestamp | 2 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| event_credential | CANDIDATE_ONLY | activity\_key\_missing | 2 |
| group_origin | UNRESOLVED | no\_observed\_issuance | 13 |
| issuance_parent | UNRESOLVED | principal\_id\_missing | 1 |
| issuance_parent | UNRESOLVED | unsupported\_identity\_type | 2 |
| issued_credential | UNRESOLVED | issued\_key\_missing | 3 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| events-s1.json | ok | records | `b303ad7d1d33c0fb` | 3 |
| events-s2.json | ok | records | `8d7d3a9720332ba1` | 4 |
| events-s3.json | ok | records | `3f23d93d488f63d2` | 4 |
| events-s4.json | ok | records | `2153d80e89febe3a` | 5 |
| events-s5.json | ok | records | `515ec93d87846842` | 5 |
| events-s6.json | ok | records | `1a68602e474afb4c` | 6 |
| events-s7.json | ok | records | `d26aed31b6bb9e60` | 8 |
| events-s8.json | ok | records | `3a0144efd869f6ef` | 9 |
| events-s9.json | ok | records | `700a464fb892047b` | 5 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
