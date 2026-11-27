# Field map, profile cloudtrail-role-links/v1

This is the list of record fields the analyser reads, where it reads them from, and what each one is allowed to do. Updated on 2026-11-03 for analysis schema v2 (tool 0.2.0): IAMUser identity, issuance view agreement and time handling changed after the review, see DESIGN.md.

## Sources checked

docs.aws.amazon.com was not reachable from the build environment (blocked by its network policy), so the field behaviour below was checked against the archived AWS documentation sources on GitHub:

- `awsdocs/aws-cloudtrail-user-guide`, files `cloudtrail-event-reference-user-identity.md`, `cloudtrail-event-reference-record-contents.md`, `cloudtrail-concepts.md`
- `awsdocs/iam-user-guide`, files `cloudtrail-integration.md`, `id_credentials_temp_control-access_monitor.md`, and (added for v2) `reference_identifiers.md` and `id_users_manage.md`

Those repos stopped updating in 2023. The live pages from the handoff are:

- [S2] https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html
- [S3] https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
- [S4] https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
- [S5] https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html
- [S6] https://docs.aws.amazon.com/awscloudtrail/latest/userguide/get-and-view-cloudtrail-log-files.html
- [S7] https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-log-file-examples.html
- [S8] https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html
- [S9] https://docs.aws.amazon.com/IAM/latest/UserGuide/id_users_rename.html

The archived copy does not contain two statements the first handoff relied on. Both were checked on the live pages in the 2026-11-03 review. docs.aws.amazon.com is still blocked from this build environment (proxy 403 on 2026-11-03), so they are recorded from the review, not reread here. No AWS experiment was run for either.

- [S4] AssumeRole, AssumeRoleWithSAML and AssumeRoleWithWebIdentity are an exception to the general rule that read-only calls have no `responseElements`. They keep `responseElements`, without `secretAccessKey`. So an issuance record with `readOnly: true` still carries the issued key.
- [S6] Duplicate deliveries can occur, usually with the same `eventID`.

The two IAM identity statements used for v2 are in the archived sources, and the review also checked them on the live pages:

- [S8] `reference_identifiers.md`: every IAM user has a unique ID, "even if you create a new IAM user that reuses a friendly name you deleted before". The old and new user have different unique IDs.
- [S9] `id_users_manage.md`: when a user is renamed or its path changes, "the unique ID for the user remains the same".

## Fields

| field | pointer | used for | not used for |
| --- | --- | --- | --- |
| eventVersion | /eventVersion | parsed as major.minor, only major 1 accepted, new minor fields allowed | float comparison |
| eventID | /eventID | record identity, duplicate and conflict detection | session or credential identity |
| eventTime | /eventTime | an exact instant (up to nanoseconds) for corroboration, candidate timing and the window; views of one issuance must agree on it | text ordering, causality, file order |
| eventSource, eventName | /eventSource, /eventName | selecting `sts.amazonaws.com` `AssumeRole` | anything else |
| userIdentity.type | /userIdentity/type | selects semantics, only AssumedRole is grouped | guessing type from an ARN |
| userIdentity.accountId | /userIdentity/accountId | half of the credential tuple, kept as a string | replacing with recipientAccountId |
| userIdentity.accessKeyId | /userIdentity/accessKeyId | other half of the tuple; for an issuance record it is the caller (parent) key | prefix checks; blank values never group |
| userIdentity.principalId (IAMUser) | /userIdentity/principalId | with accountId, the identity of an IAMUser parent [S8, S9]; an owner-side AWSAccount view must show the same value | naming a person |
| userIdentity.arn, userName (IAMUser) | /userIdentity/arn, /userIdentity/userName | names kept on the principal node, checked against accountId and each other; ARN alone only gives candidates | identity, since names are reused and changed |
| userIdentity.arn, principalId (AssumedRole) | /userIdentity/arn, /userIdentity/principalId | consistency checks, candidate narrowing | merging sessions |
| sessionContext.sessionIssuer | /userIdentity/sessionContext/sessionIssuer/* | role context, checked against the issuance roleArn | proving a unique session |
| sessionContext.attributes.creationDate | /userIdentity/sessionContext/attributes/creationDate | context, must agree within one group | a session identifier |
| sessionContext.sourceIdentity | /userIdentity/sessionContext/sourceIdentity | context on activity records | identifying a person, joining |
| requestParameters.roleArn, roleSessionName | /requestParameters/roleArn, /requestParameters/roleSessionName | issuance target and label | proof that issuance succeeded |
| requestParameters.sourceIdentity | /requestParameters/sourceIdentity | source identity asserted in the STS call | joining |
| responseElements.credentials.accessKeyId | /responseElements/credentials/accessKeyId | the exact issued key bridge | anything when errorCode is set |
| responseElements.credentials.expiration | /responseElements/credentials/expiration | context, parsed only when it carries a timezone; views of one issuance must agree on it | a guessed UTC instant |
| responseElements.assumedRoleUser | /responseElements/assumedRoleUser/arn, assumedRoleId | target account and role, checked against activity and across views | inventing a key |
| errorCode | /errorCode | marks a failed request, which never issues anything | |
| sharedEventID | /sharedEventID | ties views of one issuance delivered to two accounts; those views must agree on request, response, time and errorCode | grouping, record identity |
| recipientAccountId | /recipientAccountId | kept as context | the caller account |
| awsRegion, sourceIPAddress, userAgent | /awsRegion, /sourceIPAddress, /userAgent | display and candidate context | any join |

Source identity is read only from `/userIdentity/sessionContext/sourceIdentity` on activity and `/requestParameters/sourceIdentity` on STS calls, as the archived IAM doc describes. The tool never searches a record for the first field with that name.

## What the archived docs say, and how it is used

- `accessKeyId` "might not be present, or might be displayed as an empty string". Absent, null and empty are separate states and none of them groups.
- `creationDate` is described as ISO 8601 basic notation (`20131102T010628Z`) but the examples also use the extended form. Both are accepted for creationDate. eventTime accepts the extended form only.
- The STS examples show `expiration` as `Jul 18, 2023, 4:07:39 PM` with no timezone. That stays unparsed context.
- In cross-account AssumeRole the role owner account receives its own copy with `userIdentity.type` set to `AWSAccount`. The record contents page says each delivered copy shares `sharedEventID` but has a unique `eventID` and `recipientAccountId`.
- `responseElements` is often `null` for read calls, so a null parent is treated as unavailable evidence.
- Role session names cannot contain `/`, so an STS assumed-role ARN is split into role name and session name. The IAM role path is never rebuilt from it.

## Doc example quirks

The examples are placeholders and are not consistent enough to use as ground truth. For example, the cross-account AssumeRole example repeats the same eventID in both account views, and the role chaining example has `arn` role `JohnDoe` with a session issuer of `JohnRole1`. The fixtures here use the documented structure but write their own internally consistent values.
