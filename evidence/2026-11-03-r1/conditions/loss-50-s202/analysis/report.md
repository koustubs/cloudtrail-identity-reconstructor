# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.1.0, source commit `ecd7ded2f48026caca51810c9031b1723c066a53`.
Completeness: **complete**.
Event time window in the supplied files: 2026-01-07T00:14:30Z to 2026-08-01T16:56:50Z.

## A supported chain
No chain in these files reaches a recorded principal through exact edges only.

## An unresolved case
`0b9d0c39-6757-2e54-85e6-c57f3a050686` (event_credential) is **UNRESOLVED** because `activity_key_missing`. Candidates are drawn dashed and are not joins.

```mermaid
flowchart LR
  n0["ListBuckets 0b9d0c39-6757-2e54-85e6-c57f3a050686"]
```

## Counts
| count | value |
| --- | --- |
| input\_files\_supplied | 6 |
| input\_files\_read | 6 |
| input\_files\_duplicate | 0 |
| input\_files\_failed | 0 |
| occurrences | 27 |
| accepted\_occurrences | 27 |
| duplicate\_occurrences | 0 |
| unique\_events | 25 |
| conflicted\_event\_ids | 1 |
| conflict\_variants | 2 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | AWSAccount=1, AssumedRole=21, IAMUser=3 |
| supported\_activity\_events | 21 |
| unsupported\_identity\_events | 4 |
| activity\_without\_usable\_key | 2 |
| credential\_groups | 11 |
| issuance\_records | failed\_request=2, issued=3 |
| issuance\_actions | 3 |
| exact\_origin\_links | 2 |
| conflicted\_origins | 0 |
| candidate\_only\_origins | 0 |
| unresolved\_origins | 9 |
| parent\_links | 2 |
| complete\_chains | 0 |
| two\_hop\_chains | 0 |
| unresolved\_items | 13 |
| events\_sharing\_a\_timestamp | 0 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| event_credential | UNRESOLVED | activity\_key\_missing | 2 |
| event_record | CONFLICTED | record\_conflict | 1 |
| group_origin | UNRESOLVED | no\_observed\_issuance | 9 |
| issuance_parent | UNRESOLVED | unsupported\_identity\_type | 1 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| events-s1.json | ok | records | `5fd6e335759cd861` | 3 |
| events-s2.json | ok | records | `caeba2e969e4d245` | 4 |
| events-s3.json | ok | records | `b6dadfc6714dd09d` | 4 |
| events-s4.json | ok | records | `dfd2558ab55f5c1e` | 5 |
| events-s5.json | ok | records | `a1b3671ec6ee72c3` | 5 |
| events-s6.json | ok | records | `cac1a522f2f98035` | 6 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
