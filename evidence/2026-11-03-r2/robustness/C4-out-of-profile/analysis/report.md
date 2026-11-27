# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **complete**.
Event time window in the supplied files: 2026-04-01T09:00:00Z to 2026-04-01T09:30:00Z.

## A supported chain
No chain in these files reaches a recorded principal through exact edges only.

## An unresolved case
`g-dcb954c8405f3c73` (group_origin) is **UNRESOLVED** because `issuance_api_outside_profile`. Candidates are drawn dashed and are not joins.

```mermaid
flowchart LR
  n0["credential WEBKEY00000000000001 in 000044445555 #40;arn:aws:sts::000044445555:assumed-role/robust-role/rb#41;"]
```

## Counts
| count | value |
| --- | --- |
| input\_files\_supplied | 1 |
| input\_files\_read | 1 |
| input\_files\_duplicate | 0 |
| input\_files\_failed | 0 |
| occurrences | 5 |
| accepted\_occurrences | 4 |
| duplicate\_occurrences | 0 |
| unique\_events | 4 |
| conflicted\_event\_ids | 0 |
| conflict\_variants | 0 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 1 |
| out\_of\_scope\_by\_code | unsupported\_major\_version=1 |
| events\_by\_identity\_type | AWSService=1, AssumedRole=1, Root=1, WebIdentityUser=1 |
| supported\_activity\_events | 1 |
| unsupported\_identity\_events | 3 |
| activity\_without\_usable\_key | 0 |
| credential\_groups | 1 |
| issuance\_records | issuance\_api\_outside\_profile=1 |
| issuance\_actions | 0 |
| exact\_origin\_links | 0 |
| conflicted\_origins | 0 |
| candidate\_only\_origins | 0 |
| unresolved\_origins | 1 |
| parent\_links | 0 |
| complete\_chains | 0 |
| two\_hop\_chains | 0 |
| unresolved\_items | 1 |
| events\_sharing\_a\_timestamp | 3 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |
| group_origin | UNRESOLVED | issuance\_api\_outside\_profile | 1 |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| mixed.json | ok | records | `583ca4515c69bbc9` | 5 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
