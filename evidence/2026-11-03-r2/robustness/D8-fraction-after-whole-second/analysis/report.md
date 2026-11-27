# p08-trace analysis

Profile `cloudtrail-role-links/v1`, tool 0.2.0, source commit `972efec3a71a6800f6dcbf8f783fc730250f5550`.
Completeness: **complete**.
Event time window in the supplied files: 2026-04-01T09:00:00Z to 2026-04-01T09:00:00.25Z.

## A supported chain
Credential group `g-23918194f69b075b` traces back 1 issuance hop(s) to a recorded principal. Every edge below is an exact field match.

```mermaid
flowchart LR
  n0["IAMUser AIDAROBUSTUSER000001 in 000044445555 #40;arn:aws:iam::000044445555:user/rb-user#41;"]
  n1["AssumeRole robust-role / rb at 2026-04-01T09:00:00Z #40;f-issue#41;"]
  n2["credential RBKEY000000000000001 in 000044445555 #40;arn:aws:sts::000044445555:assumed-role/robust-role/rb#41;"]
  n0 --> n1
  n1 --> n2
```

| from | to | rule | category | cited fields |
| --- | --- | --- | --- | --- |
| IAMUser AIDAROBUSTUSER000001 in 00004... | AssumeRole robust-role / rb at 2026-0... | R3 | DIRECT_FIELD | f-issue /userIdentity/type; f-issue /userIdentity/accountId; f-issue /userIdentity/principalId; f-issue /userIdentity/arn |
| AssumeRole robust-role / rb at 2026-0... | credential RBKEY000000000000001 in 00... | R2 | EXACT_KEY_JOIN | f-issue /responseElements/credentials/accessKeyId; f-issue /responseElements/assumedRoleUser/arn; f-issue /requestParameters/roleArn; f-act /userIdentity/accountId; f-act /userIdentity/accessKeyId |

## An unresolved case
Nothing in these files is unresolved.

## Counts
| count | value |
| --- | --- |
| input\_files\_supplied | 1 |
| input\_files\_read | 1 |
| input\_files\_duplicate | 0 |
| input\_files\_failed | 0 |
| occurrences | 2 |
| accepted\_occurrences | 2 |
| duplicate\_occurrences | 0 |
| unique\_events | 2 |
| conflicted\_event\_ids | 0 |
| conflict\_variants | 0 |
| rejected\_records | 0 |
| rejected\_by\_code | none |
| out\_of\_scope\_records | 0 |
| out\_of\_scope\_by\_code | none |
| events\_by\_identity\_type | AssumedRole=1, IAMUser=1 |
| supported\_activity\_events | 1 |
| unsupported\_identity\_events | 1 |
| activity\_without\_usable\_key | 0 |
| credential\_groups | 1 |
| issuance\_records | issued=1 |
| issuance\_actions | 1 |
| exact\_origin\_links | 1 |
| conflicted\_origins | 0 |
| candidate\_only\_origins | 0 |
| unresolved\_origins | 0 |
| parent\_links | 1 |
| complete\_chains | 1 |
| two\_hop\_chains | 0 |
| unresolved\_items | 0 |
| events\_sharing\_a\_timestamp | 0 |

## Unresolved and conflicted items by reason
| kind | category | reason | items |
| --- | --- | --- | --- |

## Inputs
| alias | status | carrier | sha256 | records |
| --- | --- | --- | --- | --- |
| after.json | ok | records | `a33527a1b619f632` | 2 |

## What this does not show
- Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.
- A credential group is a recorded access key in one account. It does not identify a person.
- An IAMUser parent is the recorded principal, not the human operating it.
- A missing record can come from loss, filtering, collection scope or an incomplete export. Absence is never read as proof that nothing happened.
- Session labels, source identity, source address, user agent, Region and timing never create a join on their own.
- Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.
- Times are compared as exact instants \(up to nanoseconds\). The event\_time text is for display only.
