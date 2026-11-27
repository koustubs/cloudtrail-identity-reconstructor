# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-07T00:14:30Z to 2026-08-01T16:56:50Z.

## A supported chain
Credential group `g-53dbc4f772d485b1` traces back 1 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser AIDA8L1ZDN5TVUELX3GW7 in 008856153705 #40;arn:aws:iam::008856153705:user/hal-wj18#41;"]
  n1["AssumeRole ops-2lkc / h-1-gvd1 at 2026-01-08T21:54:59Z #40;73ba271f-cbac-54d3-5612-74a25d65ff7c#41;"]
  n2["credential ASIA45JII8IUO12C2JTY in 008856153705 #40;arn:aws:sts::008856153705:assumed-role/ops-2lkc/h-1-gvd1#41;"]
  n0 --> n1
  n1 --> n2
```

| from | to | rule | category | cited fields |
| --- | --- | --- | --- | --- |
| IAMUser AIDA8L1ZDN5TVUELX3GW7 in 0088... | AssumeRole ops-2lkc / h-1-gvd1 at 202... | R3 | DIRECT_FIELD | 73ba271f-cb... /userIdentity/type; 73ba271f-cb... /userIdentity/accountId; 73ba271f-cb... /userIdentity/principalId; 73ba271f-cb... /userIdentity/arn |
| AssumeRole ops-2lkc / h-1-gvd1 at 202... | credential ASIA45JII8IUO12C2JTY in 00... | R2 | EXACT_KEY_JOIN | 73ba271f-cb... /responseElements/credentials/accessKeyId; 73ba271f-cb... /responseElements/assumedRoleUser/arn; 73ba271f-cb... /requestParameters/roleArn; 2b167ab7-12... /userIdentity/accountId; 2b167ab7-12... /userIdentity/accessKeyId |

## An unresolved case
`g-27d23ea4f5076b87` (group_origin) is **CANDIDATE_ONLY** because `issued_key_missing`. Candidates are drawn dashed and are not joins.

```mermaid
flowchart LR
  n0["credential ASIAMGP48XOZXKC8PUPG in 008856153705 #40;arn:aws:sts::008856153705:assumed-role/ops-2lkc/night-kll2#41;"]
  n1["AssumeRole ops-2lkc / night-kll2 at 2026-01-08T21:59:58.75Z #40;184f9dd7-9d5f-02a2-3023-320affae6b0e#41;"]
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
| duplicate\_occurrences | 0 |
| unique\_events | 47 |
| conflicted\_event\_ids | 1 |
| conflict\_variants | 2 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | AWSAccount=4, AssumedRole=30, IAMUser=13 |
| supported\_activity\_events | 30 |
| unsupported\_identity\_events | 17 |
| activity\_without\_usable\_key | 2 |
| credential\_groups | 20 |
| issuance\_records | failed\_request=2, issued=13, issued\_key\_missing=1, view\_conflict=2 |
| issuance\_actions | 14 |
| exact\_origin\_links | 7 |
| conflicted\_origins | 0 |
| candidate\_only\_origins | 1 |
| unresolved\_origins | 12 |
| parent\_links | 10 |
| complete\_chains | 3 |
| two\_hop\_chains | 0 |
| unresolved\_items | 21 |
| events\_sharing\_a\_timestamp | 2 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| event_credential | UNRESOLVED | activity\_key\_missing | 2 |
| event_record | CONFLICTED | record\_conflict | 1 |
| group_origin | CANDIDATE_ONLY | issued\_key\_missing | 1 |
| group_origin | UNRESOLVED | no\_observed\_issuance | 12 |
| issuance_parent | CONFLICTED | caller\_identity\_conflict | 1 |
| issuance_parent | UNRESOLVED | unsupported\_identity\_type | 3 |
| issued_credential | CANDIDATE_ONLY | issued\_key\_missing | 1 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| events-s1.json | ok | records | `5fd6e335759cd861` | 3 |
| events-s2.json | ok | records | `caeba2e969e4d245` | 4 |
| events-s3.json | ok | records | `b6dadfc6714dd09d` | 4 |
| events-s4.json | ok | records | `dfd2558ab55f5c1e` | 5 |
| events-s5.json | ok | records | `a1b3671ec6ee72c3` | 5 |
| events-s6.json | ok | records | `9cb1f66d1ea5b4ef` | 6 |
| events-s7.json | ok | records | `41292a843e5627df` | 8 |
| events-s8.json | ok | records | `2b222b60d800fd38` | 9 |
| events-s9.json | ok | records | `2d8271fb0989f032` | 5 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
