# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **incomplete** (lookup.json: unsupported\_carrier, array.json: unsupported\_carrier, lake.json: unsupported\_carrier).
Event time window in the supplied files: None to None.

## A supported chain
No chain in these files reaches a recorded principal through exact edges only.

## An unresolved case
Nothing in these files is unresolved.

## Counts
| count | value |
| --- | --- |
| input\_files\_supplied | 3 |
| input\_files\_read | 0 |
| input\_files\_duplicate | 0 |
| input\_files\_failed | 3 |
| occurrences | 0 |
| accepted\_occurrences | 0 |
| duplicate\_occurrences | 0 |
| unique\_events | 0 |
| conflicted\_event\_ids | 0 |
| conflict\_variants | 0 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | none |
| supported\_activity\_events | 0 |
| unsupported\_identity\_events | 0 |
| activity\_without\_usable\_key | 0 |
| credential\_groups | 0 |
| issuance\_records | none |
| issuance\_actions | 0 |
| exact\_origin\_links | 0 |
| conflicted\_origins | 0 |
| candidate\_only\_origins | 0 |
| unresolved\_origins | 0 |
| parent\_links | 0 |
| complete\_chains | 0 |
| two\_hop\_chains | 0 |
| unresolved\_items | 0 |
| events\_sharing\_a\_timestamp | 0 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| lookup.json | failed \(unsupported\_carrier\) |  | `70c35de8f36c0647` | 0 |
| array.json | failed \(unsupported\_carrier\) |  | `6290abed0d2a0e40` | 0 |
| lake.json | failed \(unsupported\_carrier\) |  | `a2e0ef0c4cdd9678` | 0 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
