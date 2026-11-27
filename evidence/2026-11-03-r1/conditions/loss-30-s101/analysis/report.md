# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.1.0, source commit `ecd7ded2f48026caca51810c9031b1723c066a53`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-07T00:14:25Z to 2026-08-01T16:57:50Z.

## A supported chain
Credential group `g-1f3e183bd92b5542` traces back 1 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser arn:aws:iam::006014040549:user/gina-2b0u"]
  n1["AssumeRole spoke-reader-wthf / gina-x-swl7 at 2026-06-11T16:21:13Z #40;2c774bc3-eb22-46e0-a5d6-223f318a2080#41;"]
  n2["credential ASIAC5QGXJAFH1KG0DNL in 701011291059 #40;arn:aws:sts::701011291059:assumed-role/spoke-reader-wthf/gina-x-swl7#41;"]
  n0 --> n1
  n1 --> n2
```

| from | to | rule | category | cited fields |
| --- | --- | --- | --- | --- |
| IAMUser arn:aws:iam::006014040549:use... | AssumeRole spoke-reader-wthf / gina-x... | R3 | DIRECT_FIELD | 7e3b6a9c-c7... /userIdentity/type; 7e3b6a9c-c7... /userIdentity/accountId; 7e3b6a9c-c7... /userIdentity/arn |
| AssumeRole spoke-reader-wthf / gina-x... | credential ASIAC5QGXJAFH1KG0DNL in 70... | R2 | EXACT_KEY_JOIN | 2c774bc3-eb... /responseElements/credentials/accessKeyId; 2c774bc3-eb... /responseElements/assumedRoleUser/arn; 2c774bc3-eb... /requestParameters/roleArn; 7e3b6a9c-c7... /responseElements/credentials/accessKeyId; 7e3b6a9c-c7... /responseElements/assumedRoleUser/arn; 7e3b6a9c-c7... /requestParameters/roleArn; 06bc458e-2a... /userIdentity/accountId; 06bc458e-2a... /userIdentity/accessKeyId |

## An unresolved case
`g-2a3f8e40a8a812cb` (group_origin) is **CANDIDATE_ONLY** because `issued_key_missing`. Candidates are drawn dashed and are not joins.

```mermaid
flowchart LR
  n0["credential ASIAVNCN78T8NC33C46E in 009882846318 #40;arn:aws:sts::009882846318:assumed-role/audit-7wa1/audit-b-vhpe#41;"]
  n1["AssumeRole audit-7wa1 / audit-b-vhpe at 2026-03-03T01:43:08Z #40;9dd4da34-2c62-a8df-f8c9-a3b2d174cff3#41;"]
  n1 -.-> n0
```

## Counts
| count | value |
| --- | --- |
| input\_files\_supplied | 6 |
| input\_files\_read | 6 |
| input\_files\_duplicate | 0 |
| input\_files\_failed | 0 |
| occurrences | 40 |
| accepted\_occurrences | 40 |
| duplicate\_occurrences | 1 |
| unique\_events | 37 |
| conflicted\_event\_ids | 1 |
| conflict\_variants | 2 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | AWSAccount=1, AssumedRole=26, IAMUser=10 |
| supported\_activity\_events | 26 |
| unsupported\_identity\_events | 11 |
| activity\_without\_usable\_key | 1 |
| credential\_groups | 12 |
| issuance\_records | failed\_request=2, issued=8, issued\_key\_missing=1 |
| issuance\_actions | 8 |
| exact\_origin\_links | 6 |
| conflicted\_origins | 0 |
| candidate\_only\_origins | 1 |
| unresolved\_origins | 5 |
| parent\_links | 8 |
| complete\_chains | 6 |
| two\_hop\_chains | 0 |
| unresolved\_items | 9 |
| events\_sharing\_a\_timestamp | 2 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| event_credential | UNRESOLVED | activity\_key\_missing | 1 |
| event_record | CONFLICTED | record\_conflict | 1 |
| group_origin | CANDIDATE_ONLY | issued\_key\_missing | 1 |
| group_origin | UNRESOLVED | failed\_request | 1 |
| group_origin | UNRESOLVED | no\_observed\_issuance | 4 |
| issued_credential | CANDIDATE_ONLY | issued\_key\_missing | 1 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| events-s1.json | ok | records | `02f8d43c4829a22e` | 5 |
| events-s2.json | ok | records | `c2330e2cecd43dfe` | 6 |
| events-s3.json | ok | records | `e0c64dd14b923f91` | 6 |
| events-s4.json | ok | records | `861ba4a3e1a5b13f` | 7 |
| events-s5.json | ok | records | `a92008fc0773209a` | 8 |
| events-s6.json | ok | records | `1948b84d9a188148` | 8 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
