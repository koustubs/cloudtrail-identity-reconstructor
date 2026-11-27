# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-07T00:14:20Z to 2026-08-01T16:57:50Z.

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
| AssumeRole reader-judj / nightly-ospe... | credential ASIA7DC68J0J6UKHDXGX in 00... | R2 | EXACT_KEY_JOIN | 9aa4a004-e3... /responseElements/credentials/accessKeyId; 9aa4a004-e3... /responseElements/assumedRoleUser/arn; 9aa4a004-e3... /requestParameters/roleArn; 300ad395-1b... /userIdentity/accountId; 300ad395-1b... /userIdentity/accessKeyId |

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
| occurrences | 89 |
| accepted\_occurrences | 89 |
| duplicate\_occurrences | 1 |
| unique\_events | 86 |
| conflicted\_event\_ids | 1 |
| conflict\_variants | 2 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | AWSAccount=7, AssumedRole=51, IAMUser=28 |
| supported\_activity\_events | 51 |
| unsupported\_identity\_events | 35 |
| activity\_without\_usable\_key | 2 |
| credential\_groups | 32 |
| issuance\_records | failed\_request=2, issued=24, issued\_key\_missing=4, view\_conflict=6 |
| issuance\_actions | 25 |
| exact\_origin\_links | 18 |
| conflicted\_origins | 5 |
| candidate\_only\_origins | 4 |
| unresolved\_origins | 5 |
| parent\_links | 22 |
| complete\_chains | 15 |
| two\_hop\_chains | 0 |
| unresolved\_items | 24 |
| events\_sharing\_a\_timestamp | 12 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| event_credential | CANDIDATE_ONLY | activity\_key\_missing | 2 |
| event_record | CONFLICTED | record\_conflict | 1 |
| group_origin | CANDIDATE_ONLY | issued\_key\_missing | 4 |
| group_origin | CONFLICTED | context\_conflict | 2 |
| group_origin | CONFLICTED | view\_conflict | 3 |
| group_origin | UNRESOLVED | failed\_request | 1 |
| group_origin | UNRESOLVED | no\_observed\_issuance | 4 |
| issuance_parent | CANDIDATE_ONLY | principal\_id\_missing | 2 |
| issuance_parent | UNRESOLVED | unsupported\_identity\_type | 1 |
| issued_credential | CANDIDATE_ONLY | issued\_key\_missing | 4 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| events-s1.json | ok | records | `5da14609449608fc` | 6 |
| events-s2.json | ok | records | `6bf2819fcf6ffc1f` | 7 |
| events-s3.json | ok | records | `9f549e86b3bc788e` | 7 |
| events-s4.json | ok | records | `ae75df291a7dd1b5` | 9 |
| events-s5.json | ok | records | `e61b6e02c63a230e` | 10 |
| events-s6.json | ok | records | `34fa51bc8a888ca9` | 10 |
| events-s7.json | ok | records | `360ba1859939bdf2` | 14 |
| events-s8.json | ok | records | `296b33d862ac79dd` | 16 |
| events-s9.json | ok | records | `7ae1dc4e33a88b7d` | 10 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
