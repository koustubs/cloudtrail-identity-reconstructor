# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-07T00:14:20Z to 2026-08-01T16:58:50Z.

## A supported chain
Credential group `g-cd4a8604e22ae183` traces back 2 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser AIDAPNXMKM48R8XRFESH1 in 006613100706 #40;arn:aws:iam::006613100706:user/dave-yebz#41;"]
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
| IAMUser AIDAPNXMKM48R8XRFESH1 in 0066... | AssumeRole hop-a-as16 / dave-lzxo at ... | R3 | DIRECT_FIELD | fe9f4a65-d6... /userIdentity/type; fe9f4a65-d6... /userIdentity/accountId; fe9f4a65-d6... /userIdentity/principalId; fe9f4a65-d6... /userIdentity/arn |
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
| input\_files\_supplied | 11 |
| input\_files\_read | 10 |
| input\_files\_duplicate | 1 |
| input\_files\_failed | 0 |
| occurrences | 125 |
| accepted\_occurrences | 125 |
| duplicate\_occurrences | 26 |
| unique\_events | 97 |
| conflicted\_event\_ids | 1 |
| conflict\_variants | 2 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | AWSAccount=7, AssumedRole=58, IAMUser=32 |
| supported\_activity\_events | 58 |
| unsupported\_identity\_events | 39 |
| activity\_without\_usable\_key | 3 |
| credential\_groups | 33 |
| issuance\_records | failed\_request=2, issued=29, issued\_key\_missing=3, view\_conflict=6 |
| issuance\_actions | 28 |
| exact\_origin\_links | 23 |
| conflicted\_origins | 5 |
| candidate\_only\_origins | 3 |
| unresolved\_origins | 2 |
| parent\_links | 25 |
| complete\_chains | 20 |
| two\_hop\_chains | 1 |
| unresolved\_items | 20 |
| events\_sharing\_a\_timestamp | 16 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| event_credential | CANDIDATE_ONLY | activity\_key\_missing | 3 |
| event_record | CONFLICTED | record\_conflict | 1 |
| group_origin | CANDIDATE_ONLY | issued\_key\_missing | 3 |
| group_origin | CONFLICTED | context\_conflict | 2 |
| group_origin | CONFLICTED | view\_conflict | 3 |
| group_origin | UNRESOLVED | failed\_request | 1 |
| group_origin | UNRESOLVED | no\_observed\_issuance | 1 |
| issuance_parent | CANDIDATE_ONLY | principal\_id\_missing | 2 |
| issuance_parent | CONFLICTED | caller\_identity\_conflict | 1 |
| issued_credential | CANDIDATE_ONLY | issued\_key\_missing | 3 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| events-s1-again.json | ok | records | `cf5cf6e23134bdf1` | 7 |
| events-s1.json | duplicate\_input |  | `cf5cf6e23134bdf1` | 0 |
| events-s2.json | ok | records | `05f5a664ccb91f44` | 8 |
| events-s3.json | ok | records | `9e230ecb7fec04c2` | 8 |
| events-s4.json | ok | records | `897277854f0edb0c` | 10 |
| events-s5.json | ok | records | `9dbece5d59243599` | 11 |
| events-s6.json | ok | records | `a0958691b9d2c160` | 11 |
| events-s7.json | ok | records | `56ee83399c34f32d` | 16 |
| events-s8.json | ok | records | `93b68a060eeb4533` | 18 |
| events-s9.json | ok | records | `ef2b6af9133229e6` | 11 |
| overlap.jsonl | ok | jsonl | `009be5620ba73608` | 25 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
