# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-15T17:36:04Z to 2026-10-22T14:10:48Z.

## A supported chain
Credential group `g-fea386cf202b8524` traces back 2 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser AIDA6G5UM87OBD4D7WFWK in 004356675222 #40;arn:aws:iam::004356675222:user/dave.qnwc#41;"]
  n1["AssumeRole hop-a.dkfn / dave.ni1k at 2026-08-04T21:00:31Z #40;23870298-6aea-ea23-2949-eaedc3dac689#41;"]
  n2["credential AKIANCOHAQ8IG21MBJ3Y in 004356675222 #40;arn:aws:sts::004356675222:assumed-role/hop-a.dkfn/dave.ni1k#41;"]
  n3["AssumeRole hop-b.lkb3 / dave.ni1k at 2026-08-04T21:01:31Z #40;f4fba5b8-e9f4-21dc-eec7-a92a1d8c1ccb#41;"]
  n4["credential AKIAFKQRB4RHXGT5AQZP in 004356675222 #40;arn:aws:sts::004356675222:assumed-role/hop-b.lkb3/dave.ni1k#41;"]
  n0 --> n1
  n1 --> n2
  n2 --> n3
  n3 --> n4
```

| from | to | rule | category | cited fields |
| --- | --- | --- | --- | --- |
| IAMUser AIDA6G5UM87OBD4D7WFWK in 0043... | AssumeRole hop-a.dkfn / dave.ni1k at ... | R3 | DIRECT_FIELD | 23870298-6a... /userIdentity/type; 23870298-6a... /userIdentity/accountId; 23870298-6a... /userIdentity/principalId; 23870298-6a... /userIdentity/arn |
| AssumeRole hop-a.dkfn / dave.ni1k at ... | credential AKIANCOHAQ8IG21MBJ3Y in 00... | R2 | EXACT_KEY_JOIN | 23870298-6a... /responseElements/credentials/accessKeyId; 23870298-6a... /responseElements/assumedRoleUser/arn; 23870298-6a... /requestParameters/roleArn; 91dcf84d-fa... /userIdentity/accountId; 91dcf84d-fa... /userIdentity/accessKeyId |
| credential AKIANCOHAQ8IG21MBJ3Y in 00... | AssumeRole hop-b.lkb3 / dave.ni1k at ... | R3 | DIRECT_FIELD | f4fba5b8-e9... /userIdentity/type; f4fba5b8-e9... /userIdentity/accountId; f4fba5b8-e9... /userIdentity/accessKeyId |
| AssumeRole hop-b.lkb3 / dave.ni1k at ... | credential AKIAFKQRB4RHXGT5AQZP in 00... | R2 | EXACT_KEY_JOIN | f4fba5b8-e9... /responseElements/credentials/accessKeyId; f4fba5b8-e9... /responseElements/assumedRoleUser/arn; f4fba5b8-e9... /requestParameters/roleArn; 05fd723a-09... /userIdentity/accountId; 05fd723a-09... /userIdentity/accessKeyId |

## An unresolved case
`29dd48dd-728f-dbcd-a919-c09cc00adc9e` (event_credential) is **CANDIDATE_ONLY** because `activity_key_missing`. Candidates are drawn dashed and are not joins.

```mermaid
flowchart LR
  n0["ListBuckets 29dd48dd-728f-dbcd-a919-c09cc00adc9e"]
  n1["AssumeRole audit.i4xd / audit-a.go9r at 2026-06-20T10:19:47Z #40;14db4304-c3ef-e2da-b2f2-46cfa3c31fe6#41;"]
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
| events-s1.json | ok | records | `d8de458b5f09d0fe` | 7 |
| events-s2.json | ok | records | `dd6d1a759967a7f3` | 8 |
| events-s3.json | ok | records | `566c6a67bcfd9f08` | 8 |
| events-s4.json | ok | records | `42225b091dc51735` | 10 |
| events-s5.json | ok | records | `c23f7cf4912af986` | 11 |
| events-s6.json | ok | records | `da32ce60cfcde21c` | 11 |
| events-s7.json | ok | records | `6e756abe07d0b6e1` | 16 |
| events-s8.json | ok | records | `197293ca246f5077` | 18 |
| events-s9.json | ok | records | `513046bb92afd09e` | 11 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
