import re
from datetime import datetime, timedelta, timezone

from .jsonstrict import resolve_pointer

POINTERS = {
    "identity_type": "/userIdentity/type",
    "account": "/userIdentity/accountId",
    "access_key": "/userIdentity/accessKeyId",
    "arn": "/userIdentity/arn",
    "principal_id": "/userIdentity/principalId",
    "user_name": "/userIdentity/userName",
    "issuer_type": "/userIdentity/sessionContext/sessionIssuer/type",
    "issuer_arn": "/userIdentity/sessionContext/sessionIssuer/arn",
    "issuer_account": "/userIdentity/sessionContext/sessionIssuer/accountId",
    "issuer_principal_id": "/userIdentity/sessionContext/sessionIssuer/principalId",
    "creation_date": "/userIdentity/sessionContext/attributes/creationDate",
    "session_source_identity": "/userIdentity/sessionContext/sourceIdentity",
    "region": "/awsRegion",
    "source_ip": "/sourceIPAddress",
    "user_agent": "/userAgent",
    "error_code": "/errorCode",
    "shared_event_id": "/sharedEventID",
    "recipient_account": "/recipientAccountId",
    "role_arn": "/requestParameters/roleArn",
    "role_session_name": "/requestParameters/roleSessionName",
    "request_source_identity": "/requestParameters/sourceIdentity",
    "issued_key": "/responseElements/credentials/accessKeyId",
    "expiration": "/responseElements/credentials/expiration",
    "assumed_role_arn": "/responseElements/assumedRoleUser/arn",
    "assumed_role_id": "/responseElements/assumedRoleUser/assumedRoleId",
}
REQUIRED = ("eventVersion", "eventID", "eventTime", "eventSource", "eventName")

_EXTENDED = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{2}:\d{2})")
_BASIC = re.compile(r"(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})(?:\.(\d{1,9}))?(Z|[+-]\d{4})")
_VERSION = re.compile(r"(\d{1,4})\.(\d{1,4})")
_ACCOUNT = re.compile(r"\d{12}")


EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class BadTime(ValueError):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def parse_instant(value, allow_basic=False):
    """Timezone-aware ISO 8601 to (UTC text, nanoseconds since 1970).

    Up to nine fractional digits are kept exactly. The text drops trailing zeros, so one instant always has one
    text, but text is for display only: order and compare with the nanosecond value. Raises BadTime with code
    "unparsed" or "out_of_range" (the UTC value falls outside years 1 to 9999).
    """
    if not isinstance(value, str):
        raise BadTime("unparsed")
    m = _EXTENDED.fullmatch(value) or (_BASIC.fullmatch(value) if allow_basic else None)
    if not m:
        raise BadTime("unparsed")
    year, month, day, hour, minute, second, frac, zone = m.groups()
    try:
        dt = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=timezone.utc)
    except ValueError:
        raise BadTime("unparsed") from None
    if zone != "Z":
        sign = 1 if zone[0] == "+" else -1
        digits = zone[1:].replace(":", "")
        hours, minutes = int(digits[:2]), int(digits[2:])
        if hours > 23 or minutes > 59:
            raise BadTime("unparsed")
        try:
            dt -= sign * timedelta(hours=hours, minutes=minutes)
        except OverflowError:
            raise BadTime("out_of_range") from None
    frac = (frac or "").rstrip("0")
    delta = dt - EPOCH
    ns = (delta.days * 86400 + delta.seconds) * 10 ** 9 + int(frac.ljust(9, "0"))
    text = f"{dt.year:04d}-{dt.month:02d}-{dt.day:02d}T{dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"
    return text + (f".{frac}" if frac else "") + "Z", ns


def parse_time(value, allow_basic=False):
    """UTC text for a timezone-aware ISO 8601 value, or None when it cannot be read without guessing."""
    try:
        return parse_instant(value, allow_basic)[0]
    except BadTime:
        return None


def parse_arn(value):
    if not isinstance(value, str) or not value.startswith("arn:"):
        return None
    parts = value.split(":", 5)
    if len(parts) != 6:
        return None
    _, partition, service, region, account, resource = parts
    out = {"partition": partition, "service": service, "region": region, "account": account,
           "resource": resource, "kind": None}
    if partition != "aws" or not _ACCOUNT.fullmatch(account):
        out["kind"] = "unsupported"
        return out
    if service == "iam" and resource.startswith("role/"):
        segments = resource[5:].split("/")
        if segments[-1]:
            out.update(kind="iam_role", role_name=segments[-1], path="/" + "/".join(segments[:-1] + [""]).lstrip("/"))
    elif service == "iam" and resource.startswith("user/"):
        segments = resource[5:].split("/")
        if segments[-1]:
            out.update(kind="iam_user", user_name=segments[-1])
    elif service == "sts" and resource.startswith("assumed-role/"):
        segments = resource[13:].split("/")
        if len(segments) == 2 and all(segments):
            out.update(kind="assumed_role", role_name=segments[0], session_name=segments[1])
    return out


def _read(record, pointer):
    found, value = resolve_pointer(record, pointer)
    if not found:
        parent = pointer.rsplit("/", 1)[0]
        while parent:
            ok, node = resolve_pointer(record, parent)
            if ok:
                return "null" if node is None else ("absent" if isinstance(node, dict) else "wrong_type"), None
            parent = parent.rsplit("/", 1)[0]
        return "absent", None
    if value is None:
        return "null", None
    if not isinstance(value, str):
        return "wrong_type", None
    if value == "":
        return "empty", None
    return "value", value


class Rejected(Exception):
    def __init__(self, code, pointer, message, out_of_scope=False):
        super().__init__(message)
        self.code = code
        self.pointer = pointer
        self.out_of_scope = out_of_scope


def normalise(record):
    """Return the normalised view of one supplied record, or raise Rejected."""
    for name in REQUIRED:
        if name not in record:
            raise Rejected("missing_field", f"/{name}", f"required field {name} is missing")
        if not isinstance(record[name], str) or not record[name]:
            raise Rejected("wrong_type", f"/{name}", f"{name} must be a non-empty string")
    m = _VERSION.fullmatch(record["eventVersion"])
    if not m:
        raise Rejected("invalid_version", "/eventVersion", "eventVersion is not MAJOR.MINOR")
    major, minor = int(m.group(1)), int(m.group(2))
    if major != 1:
        raise Rejected("unsupported_major_version", "/eventVersion",
                       f"eventVersion major {major} is outside the profile", out_of_scope=True)
    try:
        event_time, event_ns = parse_instant(record["eventTime"])
    except BadTime as exc:
        if exc.code == "out_of_range":
            raise Rejected("time_out_of_range", "/eventTime",
                           "eventTime falls outside years 1 to 9999 once converted to UTC") from None
        raise Rejected("invalid_time", "/eventTime", "eventTime is not a timezone-aware ISO 8601 value") from None
    identity = record.get("userIdentity")
    if not isinstance(identity, dict):
        raise Rejected("wrong_type" if "userIdentity" in record else "missing_field", "/userIdentity",
                       "userIdentity must be an object")
    if not isinstance(identity.get("type"), str) or not identity["type"]:
        raise Rejected("wrong_type" if "type" in identity else "missing_field", "/userIdentity/type",
                       "userIdentity.type must be a non-empty string")

    f, missing = {}, {}
    for name, pointer in POINTERS.items():
        state, value = _read(record, pointer)
        f[name] = value
        if state != "value":
            missing[name] = state
    notes, ns = [], {"event": event_ns, "creation_date": None, "expiration": None}
    unparsed_note = {"creation_date": "creation_date_unparsed", "expiration": "expiration_unparsed_no_timezone"}
    for name, unparsed in unparsed_note.items():
        f[f"{name}_utc"] = None
        if f[name] is None:
            continue
        try:
            f[f"{name}_utc"], ns[name] = parse_instant(f[name], allow_basic=True)
        except BadTime as exc:
            notes.append(f"{name}_out_of_range" if exc.code == "out_of_range" else unparsed)
    if f["account"] is not None and not _ACCOUNT.fullmatch(f["account"]):
        notes.append("account_not_12_digits")
    ro = record.get("readOnly")
    return {
        "event_id": record["eventID"],
        "event_version": record["eventVersion"],
        "event_time": event_time,
        "event_time_raw": record["eventTime"],
        "ns": ns,
        "event_source": record["eventSource"],
        "event_name": record["eventName"],
        "read_only": ro if isinstance(ro, bool) else None,
        "f": f,
        "missing": missing,
        "notes": notes,
    }
