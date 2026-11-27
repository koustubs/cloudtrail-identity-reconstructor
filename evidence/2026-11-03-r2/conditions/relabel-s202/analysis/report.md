# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **complete**.
Event time window in the supplied files: 2026-02-10T13:10:16Z to 2026-10-20T03:06:21Z.

## A supported chain
Credential group `g-e0dfb891c8371338` traces back 2 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser AIDAZ0PTK6G73PT6MCM0C in 005139885447 #40;arn:aws:iam::005139885447:user/dave.vmse#41;"]
  n1["AssumeRole hop-a.tshv / dave.cf3i at 2026-06-03T20:34:58Z #40;0b184c7f-37ac-3929-a01e-cd4166a94982#41;"]
  n2["credential AKIACIN0505WGP97QUV2 in 005139885447 #40;arn:aws:sts::005139885447:assumed-role/hop-a.tshv/dave.cf3i#41;"]
  n3["AssumeRole hop-b.oux9 / dave.cf3i at 2026-06-03T20:35:58Z #40;dcea60f5-d60a-fbe3-b718-8c32cff7199f#41;"]
  n4["credential AKIABQPB4QV2D58RN93E in 005139885447 #40;arn:aws:sts::005139885447:assumed-role/hop-b.oux9/dave.cf3i#41;"]
  n0 --> n1
  n1 --> n2
  n2 --> n3
  n3 --> n4
```

| from | to | rule | category | cited fields |
| --- | --- | --- | --- | --- |
| IAMUser AIDAZ0PTK6G73PT6MCM0C in 0051... | AssumeRole hop-a.tshv / dave.cf3i at ... | R3 | DIRECT_FIELD | 0b184c7f-37... /userIdentity/type; 0b184c7f-37... /userIdentity/accountId; 0b184c7f-37... /userIdentity/principalId; 0b184c7f-37... /userIdentity/arn |
| AssumeRole hop-a.tshv / dave.cf3i at ... | credential AKIACIN0505WGP97QUV2 in 00... | R2 | EXACT_KEY_JOIN | 0b184c7f-37... /responseElements/credentials/accessKeyId; 0b184c7f-37... /responseElements/assumedRoleUser/arn; 0b184c7f-37... /requestParameters/roleArn; 72c0dad8-9d... /userIdentity/accountId; 72c0dad8-9d... /userIdentity/accessKeyId |
| credential AKIACIN0505WGP97QUV2 in 00... | AssumeRole hop-b.oux9 / dave.cf3i at ... | R3 | DIRECT_FIELD | dcea60f5-d6... /userIdentity/type; dcea60f5-d6... /userIdentity/accountId; dcea60f5-d6... /userIdentity/accessKeyId |
| AssumeRole hop-b.oux9 / dave.cf3i at ... | credential AKIABQPB4QV2D58RN93E in 00... | R2 | EXACT_KEY_JOIN | dcea60f5-d6... /responseElements/credentials/accessKeyId; dcea60f5-d6... /responseElements/assumedRoleUser/arn; dcea60f5-d6... /requestParameters/roleArn; 3a12ef93-41... /userIdentity/accountId; 3a12ef93-41... /userIdentity/accessKeyId |

## An unresolved case
`35104fe7-962a-e3c2-ea5d-e00727c3a01b` (event_credential) is **CANDIDATE_ONLY** because `activity_key_missing`. Candidates are drawn dashed and are not joins.

```mermaid
flowchart LR
  n0["ListBuckets 35104fe7-962a-e3c2-ea5d-e00727c3a01b"]
  n1["AssumeRole audit.r2b9 / audit-a.lrbk at 2026-05-07T09:41:05Z #40;293fadd5-1463-cc36-2e6c-3804f1d4b981#41;"]
  n1 -.-> n0
```

## Counts
| count | value |
| --- | --- |
| input\_files\_supplied | 9 |
| input\_files\_read | 9 |
| input\_files\_duplicate | 0 |
| input\_files\_failed | 0 |
| occurrences | 100 |
| accepted\_occurrences | 100 |
| duplicate\_occurrences | 1 |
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
| events-s1.json | ok | records | `c13758398f3186a0` | 7 |
| events-s2.json | ok | records | `2ecad77468776dbb` | 8 |
| events-s3.json | ok | records | `9eca6445816ab162` | 8 |
| events-s4.json | ok | records | `65f3db9be3c0f07a` | 10 |
| events-s5.json | ok | records | `fb3ef48a45078cfa` | 11 |
| events-s6.json | ok | records | `8fe363c26ef12911` | 11 |
| events-s7.json | ok | records | `966468558c43cbc3` | 16 |
| events-s8.json | ok | records | `e1187c8cdbf26b1f` | 18 |
| events-s9.json | ok | records | `273583d12f25a1ef` | 11 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
