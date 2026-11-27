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
| AssumeRole hop-b-325r / dave-lzxo at ... | credential ASIAGDYURA5XVG23LWHB in 00... | R2 | EXACT_KEY_JOIN | 8937568a-23... /responseElements/credentials/accessKeyId; 8937568a-23... /responseElements/assumedRoleUser/arn; 8937568a-23... /requestParameters/roleArn; 63774111-7f... /userIdentity/accountId; 63774111-7f... /userIdentity/accessKeyId |

## An unresolved case
`g-27d23ea4f5076b87` (group_origin) is **CANDIDATE_ONLY** because `issued_key_missing`. Candidates are drawn dashed and are not joins.

```mermaid
flowchart LR
  n0["credential ASIAMGP48XOZXKC8PUPG in 008856153705 #40;arn:aws:sts::008856153705:assumed-role/ops-2lkc/night-kll2#41;"]
  n1["AssumeRole ops-2lkc / night-kll2 at 2026-01-08T21:59:59.5Z #40;4646db9e-bb28-5d05-1a61-b7384ca6cec9#41;"]
  n2["AssumeRole ops-2lkc / night-kll2 at 2026-01-08T21:59:58.75Z #40;184f9dd7-9d5f-02a2-3023-320affae6b0e#41;"]
  n1 -.-> n0
  n2 -.-> n0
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
| events\_by\_identity\_type | AWSAccount=5, AssumedRole=42, IAMUser=22 |
| supported\_activity\_events | 42 |
| unsupported\_identity\_events | 27 |
| activity\_without\_usable\_key | 3 |
| credential\_groups | 26 |
| issuance\_records | failed\_request=1, issued=22, issued\_key\_missing=3, view\_conflict=2 |
| issuance\_actions | 23 |
| exact\_origin\_links | 12 |
| conflicted\_origins | 3 |
| candidate\_only\_origins | 3 |
| unresolved\_origins | 8 |
| parent\_links | 18 |
| complete\_chains | 9 |
| two\_hop\_chains | 1 |
| unresolved\_items | 26 |
| events\_sharing\_a\_timestamp | 6 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| event_credential | UNRESOLVED | activity\_key\_missing | 3 |
| event_record | CONFLICTED | record\_conflict | 1 |
| group_origin | CANDIDATE_ONLY | issued\_key\_missing | 3 |
| group_origin | CONFLICTED | context\_conflict | 2 |
| group_origin | CONFLICTED | view\_conflict | 1 |
| group_origin | UNRESOLVED | no\_observed\_issuance | 8 |
| issuance_parent | CANDIDATE_ONLY | principal\_id\_missing | 1 |
| issuance_parent | CONFLICTED | caller\_identity\_conflict | 1 |
| issuance_parent | UNRESOLVED | principal\_id\_missing | 1 |
| issuance_parent | UNRESOLVED | unsupported\_identity\_type | 2 |
| issued_credential | CANDIDATE_ONLY | issued\_key\_missing | 3 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| events-s1.json | ok | records | `2384c1b1230c45a5` | 5 |
| events-s2.json | ok | records | `499223fcb5aba89d` | 6 |
| events-s3.json | ok | records | `c79c4627dcc98608` | 6 |
| events-s4.json | ok | records | `48208bc6c5f39dfd` | 7 |
| events-s5.json | ok | records | `50a87e86bb22ae4c` | 8 |
| events-s6.json | ok | records | `bb9e686f0221aff0` | 7 |
| events-s7.json | ok | records | `b058dcd4330be922` | 11 |
| events-s8.json | ok | records | `019872cf4e0614fd` | 13 |
| events-s9.json | ok | records | `34b368068687e745` | 8 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
