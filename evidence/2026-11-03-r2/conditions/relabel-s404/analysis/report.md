# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-16T00:40:36Z to 2026-06-29T17:37:35Z.

## A supported chain
Credential group `g-051ba17a614d3302` traces back 2 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser AIDASN5I1URKK6GAFU425 in 006707923149 #40;arn:aws:iam::006707923149:user/dave.hssw#41;"]
  n1["AssumeRole hop-a.3nhp / dave.efvr at 2026-02-04T00:58:10Z #40;4500b820-793b-e76c-fb5d-aff360adb290#41;"]
  n2["credential AKIA834UOC88CEGRU4W8 in 006707923149 #40;arn:aws:sts::006707923149:assumed-role/hop-a.3nhp/dave.efvr#41;"]
  n3["AssumeRole hop-b.h7pj / dave.efvr at 2026-02-04T00:59:10Z #40;fee2c2d0-f4c6-12e2-c146-b5faf11890ba#41;"]
  n4["credential AKIAGSMEOJVR6X14ZBCG in 006707923149 #40;arn:aws:sts::006707923149:assumed-role/hop-b.h7pj/dave.efvr#41;"]
  n0 --> n1
  n1 --> n2
  n2 --> n3
  n3 --> n4
```

| from | to | rule | category | cited fields |
| --- | --- | --- | --- | --- |
| IAMUser AIDASN5I1URKK6GAFU425 in 0067... | AssumeRole hop-a.3nhp / dave.efvr at ... | R3 | DIRECT_FIELD | 4500b820-79... /userIdentity/type; 4500b820-79... /userIdentity/accountId; 4500b820-79... /userIdentity/principalId; 4500b820-79... /userIdentity/arn |
| AssumeRole hop-a.3nhp / dave.efvr at ... | credential AKIA834UOC88CEGRU4W8 in 00... | R2 | EXACT_KEY_JOIN | 4500b820-79... /responseElements/credentials/accessKeyId; 4500b820-79... /responseElements/assumedRoleUser/arn; 4500b820-79... /requestParameters/roleArn; 9ff61256-d0... /userIdentity/accountId; 9ff61256-d0... /userIdentity/accessKeyId |
| credential AKIA834UOC88CEGRU4W8 in 00... | AssumeRole hop-b.h7pj / dave.efvr at ... | R3 | DIRECT_FIELD | fee2c2d0-f4... /userIdentity/type; fee2c2d0-f4... /userIdentity/accountId; fee2c2d0-f4... /userIdentity/accessKeyId |
| AssumeRole hop-b.h7pj / dave.efvr at ... | credential AKIAGSMEOJVR6X14ZBCG in 00... | R2 | EXACT_KEY_JOIN | fee2c2d0-f4... /responseElements/credentials/accessKeyId; fee2c2d0-f4... /responseElements/assumedRoleUser/arn; fee2c2d0-f4... /requestParameters/roleArn; 1fbef344-32... /userIdentity/accountId; 1fbef344-32... /userIdentity/accessKeyId |

## An unresolved case
`22b50d08-3118-f859-2c5d-7748620a3263` (event_credential) is **CANDIDATE_ONLY** because `activity_key_missing`. Candidates are drawn dashed and are not joins.

```mermaid
flowchart LR
  n0["ListBuckets 22b50d08-3118-f859-2c5d-7748620a3263"]
  n1["AssumeRole audit.d1ke / audit-a.5del at 2026-02-01T13:07:54Z #40;319bc740-2804-2c2d-3702-b258cf90be6b#41;"]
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
| events-s1.json | ok | records | `988fff19dd609567` | 7 |
| events-s2.json | ok | records | `eca4d1bf43fe738a` | 8 |
| events-s3.json | ok | records | `09d8da9000342b87` | 8 |
| events-s4.json | ok | records | `515e0b8f36c6fd17` | 10 |
| events-s5.json | ok | records | `0fb2b4226edbeb84` | 11 |
| events-s6.json | ok | records | `333dc2b493612ce4` | 11 |
| events-s7.json | ok | records | `57c5634498a90535` | 16 |
| events-s8.json | ok | records | `fb8aabe176fa8971` | 18 |
| events-s9.json | ok | records | `9536c61e3a9eb65b` | 11 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
