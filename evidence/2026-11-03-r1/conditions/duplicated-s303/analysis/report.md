# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.1.0, source commit `ecd7ded2f48026caca51810c9031b1723c066a53`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-07T00:14:20Z to 2026-08-01T16:58:50Z.

## A supported chain
Credential group `g-cd4a8604e22ae183` traces back 2 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser arn:aws:iam::006613100706:user/dave-yebz"]
  n1["AssumeRole hop-a-as16 / dave-lzxo at 2026-04-29T16:08:06Z #40;fe9f4a65-d6b9-e1ba-7142-8ac25c2ac9a1#41;"]
  n2["credential ASIA6DYPZZW21CBDS6FP in 006613100706 #40;arn:aws:sts::006613100706:assumed-role/hop-a-as16/dave-lzxo#41;"]
  n3["AssumeRole hop-b-325r / dave-lzxo at 2026-04-29T16:09:06Z #40;8937568a-2337-d3e2-9bdc-7e2fa4a208b0#41;"]
  n4["credential ASIAGDYURA5XVG23LWHB in 006613100706 #40;arn:aws:sts::006613100706:assumed-role/hop-b-325r/dave-lzxo#41;"]
  n0 --> n1
  n1 --> n2
  n2 --> n3
  n3 --> n4
```

| from | to | rule | category | cited fields |
| --- | --- | --- | --- | --- |
| IAMUser arn:aws:iam::006613100706:use... | AssumeRole hop-a-as16 / dave-lzxo at ... | R3 | DIRECT_FIELD | fe9f4a65-d6... /userIdentity/type; fe9f4a65-d6... /userIdentity/accountId; fe9f4a65-d6... /userIdentity/arn |
| AssumeRole hop-a-as16 / dave-lzxo at ... | credential ASIA6DYPZZW21CBDS6FP in 00... | R2 | EXACT_KEY_JOIN | fe9f4a65-d6... /responseElements/credentials/accessKeyId; fe9f4a65-d6... /responseElements/assumedRoleUser/arn; fe9f4a65-d6... /requestParameters/roleArn; 8937568a-23... /userIdentity/accountId; 8937568a-23... /userIdentity/accessKeyId |
| credential ASIA6DYPZZW21CBDS6FP in 00... | AssumeRole hop-b-325r / dave-lzxo at ... | R3 | DIRECT_FIELD | 8937568a-23... /userIdentity/type; 8937568a-23... /userIdentity/accountId; 8937568a-23... /userIdentity/accessKeyId |
| AssumeRole hop-b-325r / dave-lzxo at ... | credential ASIAGDYURA5XVG23LWHB in 00... | R2 | EXACT_KEY_JOIN | 8937568a-23... /responseElements/credentials/accessKeyId; 8937568a-23... /responseElements/assumedRoleUser/arn; 8937568a-23... /requestParameters/roleArn; 5c1f4286-85... /userIdentity/accountId; 5c1f4286-85... /userIdentity/accessKeyId |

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
| input\_files\_supplied | 8 |
| input\_files\_read | 7 |
| input\_files\_duplicate | 1 |
| input\_files\_failed | 0 |
| occurrences | 69 |
| accepted\_occurrences | 69 |
| duplicate\_occurrences | 15 |
| unique\_events | 52 |
| conflicted\_event\_ids | 1 |
| conflict\_variants | 2 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | AWSAccount=1, AssumedRole=38, IAMUser=13 |
| supported\_activity\_events | 38 |
| unsupported\_identity\_events | 14 |
| activity\_without\_usable\_key | 3 |
| credential\_groups | 14 |
| issuance\_records | failed\_request=2, issued=12, issued\_key\_missing=1 |
| issuance\_actions | 12 |
| exact\_origin\_links | 10 |
| conflicted\_origins | 1 |
| candidate\_only\_origins | 1 |
| unresolved\_origins | 2 |
| parent\_links | 12 |
| complete\_chains | 10 |
| two\_hop\_chains | 1 |
| unresolved\_items | 9 |
| events\_sharing\_a\_timestamp | 2 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| event_credential | CANDIDATE_ONLY | activity\_key\_missing | 3 |
| event_record | CONFLICTED | record\_conflict | 1 |
| group_origin | CANDIDATE_ONLY | issued\_key\_missing | 1 |
| group_origin | CONFLICTED | context\_conflict | 1 |
| group_origin | UNRESOLVED | failed\_request | 1 |
| group_origin | UNRESOLVED | no\_observed\_issuance | 1 |
| issued_credential | CANDIDATE_ONLY | issued\_key\_missing | 1 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| events-s1-again.json | ok | records | `cf5cf6e23134bdf1` | 7 |
| events-s1.json | duplicate\_input |  | `cf5cf6e23134bdf1` | 0 |
| events-s2.json | ok | records | `05f5a664ccb91f44` | 8 |
| events-s3.json | ok | records | `9e230ecb7fec04c2` | 8 |
| events-s4.json | ok | records | `897277854f0edb0c` | 10 |
| events-s5.json | ok | records | `9dbece5d59243599` | 11 |
| events-s6.json | ok | records | `24b212ea8c17bdfe` | 11 |
| overlap.jsonl | ok | jsonl | `e1404d38e1d77304` | 14 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
