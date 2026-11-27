# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-07T00:14:25Z to 2026-08-01T16:58:50Z.

## A supported chain
Credential group `g-1f3e183bd92b5542` traces back 1 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser AIDAPLKWKFZ199J4D1M9Q in 006014040549 #40;arn:aws:iam::006014040549:user/gina-2b0u#41;"]
  n1["AssumeRole spoke-reader-wthf / gina-x-swl7 at 2026-06-11T16:21:13Z #40;2c774bc3-eb22-46e0-a5d6-223f318a2080#41;"]
  n2["credential ASIAC5QGXJAFH1KG0DNL in 701011291059 #40;arn:aws:sts::701011291059:assumed-role/spoke-reader-wthf/gina-x-swl7#41;"]
  n0 --> n1
  n1 --> n2
```

| from | to | rule | category | cited fields |
| --- | --- | --- | --- | --- |
| IAMUser AIDAPLKWKFZ199J4D1M9Q in 0060... | AssumeRole spoke-reader-wthf / gina-x... | R3 | DIRECT_FIELD | 7e3b6a9c-c7... /userIdentity/type; 7e3b6a9c-c7... /userIdentity/accountId; 7e3b6a9c-c7... /userIdentity/principalId; 7e3b6a9c-c7... /userIdentity/arn |
| AssumeRole spoke-reader-wthf / gina-x... | credential ASIAC5QGXJAFH1KG0DNL in 70... | R2 | EXACT_KEY_JOIN | 2c774bc3-eb... /responseElements/credentials/accessKeyId; 2c774bc3-eb... /responseElements/assumedRoleUser/arn; 2c774bc3-eb... /requestParameters/roleArn; 7e3b6a9c-c7... /responseElements/credentials/accessKeyId; 7e3b6a9c-c7... /responseElements/assumedRoleUser/arn; 7e3b6a9c-c7... /requestParameters/roleArn; 06bc458e-2a... /userIdentity/accountId; 06bc458e-2a... /userIdentity/accessKeyId |

## An unresolved case
`0b9d0c39-6757-2e54-85e6-c57f3a050686` (event_credential) is **CANDIDATE_ONLY** because `activity_key_missing`. Candidates are drawn dashed and are not joins.

```mermaid
flowchart LR
  n0["ListBuckets 0b9d0c39-6757-2e54-85e6-c57f3a050686"]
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
| occurrences | 71 |
| accepted\_occurrences | 71 |
| duplicate\_occurrences | 0 |
| unique\_events | 69 |
| conflicted\_event\_ids | 1 |
| conflict\_variants | 2 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | AWSAccount=6, AssumedRole=43, IAMUser=20 |
| supported\_activity\_events | 43 |
| unsupported\_identity\_events | 26 |
| activity\_without\_usable\_key | 3 |
| credential\_groups | 26 |
| issuance\_records | issued=18, issued\_key\_missing=3, view\_conflict=6 |
| issuance\_actions | 19 |
| exact\_origin\_links | 11 |
| conflicted\_origins | 2 |
| candidate\_only\_origins | 3 |
| unresolved\_origins | 10 |
| parent\_links | 16 |
| complete\_chains | 9 |
| two\_hop\_chains | 0 |
| unresolved\_items | 25 |
| events\_sharing\_a\_timestamp | 10 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| event_credential | CANDIDATE_ONLY | activity\_key\_missing | 3 |
| event_record | CONFLICTED | record\_conflict | 1 |
| group_origin | CANDIDATE_ONLY | issued\_key\_missing | 3 |
| group_origin | CONFLICTED | view\_conflict | 2 |
| group_origin | UNRESOLVED | no\_observed\_issuance | 10 |
| issuance_parent | CANDIDATE_ONLY | principal\_id\_missing | 2 |
| issuance_parent | UNRESOLVED | unsupported\_identity\_type | 1 |
| issued_credential | CANDIDATE_ONLY | issued\_key\_missing | 3 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| events-s1.json | ok | records | `5a7c64af3aa59e15` | 5 |
| events-s2.json | ok | records | `f14cbeaa3ae41b69` | 6 |
| events-s3.json | ok | records | `0dfd85755259ceae` | 6 |
| events-s4.json | ok | records | `0aa617c3ecfd365c` | 7 |
| events-s5.json | ok | records | `89fc62dfd4fa6df7` | 8 |
| events-s6.json | ok | records | `b94ee642589f0739` | 7 |
| events-s7.json | ok | records | `9ef49e17bcb8e6d6` | 11 |
| events-s8.json | ok | records | `a6d326ff5a6903aa` | 13 |
| events-s9.json | ok | records | `52f6fb175741d826` | 8 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
