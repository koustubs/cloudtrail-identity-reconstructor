import gzip
import itertools
import json
import socket
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from p08_trace.analyse import analyse  # noqa: E402

_ids = itertools.count(1)


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    def blocked(*args, **kwargs):
        raise RuntimeError("network access attempted during a test")
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)


def role_arn(account, role, path="/"):
    return f"arn:aws:iam::{account}:role{path}{role}"


def assumed(account, key, role, session, path="/", source_identity=None, creation="2026-03-01T00:00:00Z"):
    ident = {
        "type": "AssumedRole",
        "principalId": f"AROA{role.upper()[:8]:X<8}000000001:{session}",
        "arn": f"arn:aws:sts::{account}:assumed-role/{role}/{session}",
        "accountId": account,
        "sessionContext": {
            "sessionIssuer": {"type": "Role", "principalId": f"AROA{role.upper()[:8]:X<8}000000001",
                              "arn": role_arn(account, role, path), "accountId": account, "userName": role},
            "attributes": {"creationDate": creation, "mfaAuthenticated": "false"},
        },
    }
    if key is not ...:
        ident["accessKeyId"] = key
    if source_identity:
        ident["sessionContext"]["sourceIdentity"] = source_identity
    return ident


def iam_user(account, name, key="USERKEY000000000001"):
    return {"type": "IAMUser", "principalId": "AIDA" + name.upper().ljust(17, "0")[:17],
            "arn": f"arn:aws:iam::{account}:user/{name}", "accountId": account, "accessKeyId": key, "userName": name}


def event(identity, source="s3.amazonaws.com", name="ListBuckets", t="2026-03-01T00:01:00Z", region="us-east-1",
          eid=None, **extra):
    rec = {"eventVersion": "1.08", "userIdentity": identity, "eventTime": t, "eventSource": source,
           "eventName": name, "awsRegion": region, "sourceIPAddress": "192.0.2.1", "userAgent": "test-agent",
           "requestParameters": None, "responseElements": None, "eventID": eid or f"ev-{next(_ids):06d}",
           "readOnly": True, "eventType": "AwsApiCall", "recipientAccountId": identity.get("accountId")}
    rec.update(extra)
    return rec


def assume_role(caller, account, role, session, issued_key, path="/", t="2026-03-01T00:00:00Z", eid=None,
                error=None, source_identity=None, shared=None, recipient=None):
    req = {"roleArn": role_arn(account, role, path), "roleSessionName": session}
    if source_identity:
        req["sourceIdentity"] = source_identity
    resp = None
    if issued_key is not None:
        creds = {"sessionToken": "synthetic-not-a-token", "expiration": "Mar 1, 2026, 1:00:00 AM"}
        if issued_key is not ...:
            creds["accessKeyId"] = issued_key
        resp = {"credentials": creds,
                "assumedRoleUser": {"assumedRoleId": f"AROA{role.upper()[:8]:X<8}000000001:{session}",
                                    "arn": f"arn:aws:sts::{account}:assumed-role/{role}/{session}"}}
    extra = {"requestParameters": req, "responseElements": resp}
    if error:
        extra["errorCode"] = error
        extra["errorMessage"] = "not authorized"
    if shared:
        extra["sharedEventID"] = shared
    rec = event(caller, source="sts.amazonaws.com", name="AssumeRole", t=t, eid=eid, **extra)
    rec["recipientAccountId"] = recipient or account
    return rec


def write_records(path, records, carrier="records"):
    path = Path(path)
    if carrier == "records":
        data = json.dumps({"Records": records}).encode()
    elif carrier == "jsonl":
        data = "".join(json.dumps(r) + "\n" for r in records).encode()
    else:
        data = json.dumps(records[0]).encode()
    if path.suffix == ".gz":
        data = gzip.compress(data, mtime=0)
    path.write_bytes(data)
    return path


@pytest.fixture
def run(tmp_path):
    counter = itertools.count()

    def _run(*batches, carrier="records", limits=None):
        paths = []
        for batch in batches:
            if isinstance(batch, (str, Path)):
                paths.append(str(batch))
                continue
            p = tmp_path / f"in-{next(counter)}.json"
            write_records(p, batch, carrier)
            paths.append(str(p))
        return analyse(paths, limits)
    return _run


def group_members(analysis):
    return sorted(sorted(g["members"]) for g in analysis["groups"])


def origin_of(analysis, key):
    for g in analysis["groups"]:
        if g["access_key"] == key:
            return g["origin"]
    raise KeyError(key)


def views_of(analysis, action_id):
    for a in analysis["issuance_actions"]:
        if a["action_id"] == action_id:
            return a["views"]
    raise KeyError(action_id)
