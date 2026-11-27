import copy
import random
import string
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from p08_trace.fsutil import FreshDir, OutputError, write_json

from .ledger import LedgerError, load_ledger, uses

UPPER = string.ascii_uppercase + string.digits
LOWER = string.ascii_lowercase + string.digits
MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
TOKEN = "synthetic-placeholder-not-a-session-token"


def _iso(dt, zone=None):
    """eventTime text. Whole seconds unless the ledger time has a fraction; zone like +05:30 writes local time."""
    offset = timedelta()
    if zone:
        sign = 1 if zone[0] == "+" else -1
        offset = sign * timedelta(hours=int(zone[1:3]), minutes=int(zone[4:6]))
    local = dt + offset
    text = local.strftime("%Y-%m-%dT%H:%M:%S")
    if local.microsecond:
        text += f".{local.microsecond // 1000:03d}" if local.microsecond % 1000 == 0 else f".{local.microsecond:06d}"
    return text + (zone or "Z")


def _expiration(dt):
    hour = dt.hour % 12 or 12
    return f"{MONTHS[dt.month - 1]} {dt.day}, {dt.year}, {hour}:{dt.minute:02d}:{dt.second:02d} " \
           f"{'AM' if dt.hour < 12 else 'PM'}"


class Renderer:
    """Turns one ledger into CloudTrail-shaped records. Values are random per seed, structure follows the ledger."""

    def __init__(self, led, seed, style="standard"):
        self.led = led
        self.rng = random.Random(f"{led['ledger']}:{seed}:{style}")
        self.style = style
        self.base = datetime(2026, 1, 1, tzinfo=timezone.utc) + timedelta(
            days=self.rng.randrange(300), seconds=self.rng.randrange(86400))
        self.accounts = {}
        for n, name in enumerate(led["accounts"]):
            digits = f"{self.rng.randrange(10 ** 12):012d}"
            self.accounts[name] = "00" + digits[2:] if n == 0 else digits
        self.labels = {}
        self.roles = {rid: {"account": self.accounts[r["account"]], "path": r.get("path", "/"),
                            "name": self._label("role", rid), "id": "AROA" + self._code(17)}
                      for rid, r in led["roles"].items()}
        self.users = {}
        for uid, u in led["users"].items():
            self.users[uid] = {"account": self.accounts[u["account"]], "name": self._label("user", u.get("same_name_as", uid)),
                               "id": "AIDA" + self._code(17), "ip": u.get("ip", "192.0.2.1"),
                               "agent": u.get("agent", "aws-cli/2.0")}
            if u.get("renamed"):
                self.users[uid].update(renamed_at=u["renamed"]["t"], new_name=self._label("user", u["renamed"]["to"]))
        user_prefix, session_prefix = ("AKIA", "ASIA") if style == "standard" else ("ZQ", "AKIA")
        self.keys = {}
        for cid, c in led["credentials"].items():
            self.keys[cid] = (user_prefix if "user" in c else session_prefix) + self._code(16)
        self.events = {e["id"]: e for e in led["events"]}

    def _code(self, n, alphabet=UPPER):
        return "".join(self.rng.choice(alphabet) for _ in range(n))

    def _label(self, kind, value):
        key = (kind, value)
        if key not in self.labels:
            sep = "-" if self.style == "standard" else "."
            self.labels[key] = f"{value}{sep}{self._code(4, LOWER)}"
        return self.labels[key]

    def _uuid(self):
        h = f"{self.rng.getrandbits(128):032x}"
        return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"

    def _time(self, t):
        return self.base + timedelta(seconds=t)

    def role_arn(self, rid):
        r = self.roles[rid]
        return f"arn:aws:iam::{r['account']}:role{r['path']}{r['name']}"

    def session_arn(self, rid, session):
        r = self.roles[rid]
        return f"arn:aws:sts::{r['account']}:assumed-role/{r['name']}/{session}"

    def user_name(self, uid, t=None):
        u = self.users[uid]
        return u["new_name"] if "new_name" in u and t is not None and t >= u["renamed_at"] else u["name"]

    def user_arn(self, uid, t=None, account=None):
        return f"arn:aws:iam::{account or self.users[uid]['account']}:user/{self.user_name(uid, t)}"

    def _context_user(self, cid):
        c = self.led["credentials"][cid]
        while "user" not in c:
            issuer = self.events.get(c.get("issued_by") or "")
            if issuer is None:
                return next(iter(self.users.values()))
            c = self.led["credentials"][issuer["caller"]]
        return self.users[c["user"]]

    def identity(self, cid, event=None):
        c = self.led["credentials"][cid]
        if "user" in c:
            u, e = self.users[c["user"]], event or {}
            arn_account = self.accounts[e["caller_arn_account"]] if e.get("caller_arn_account") else None
            ident = {"type": "IAMUser", "principalId": u["id"], "arn": self.user_arn(c["user"], e.get("t"), arn_account),
                     "accountId": u["account"], "accessKeyId": self.keys[cid], "userName": self.user_name(c["user"], e.get("t"))}
            if e.get("render", {}).get("principal_id") == "absent":
                del ident["principalId"]
            return ident
        rid = (event or {}).get("assert_role") or c["role"]
        role = self.roles[rid]
        session = self._label("session", c["session"])
        issued = self.events.get(c.get("issued_by") or "")
        created = self._time(issued["t"]) if issued else self.base - timedelta(seconds=600)
        created_text = created.strftime("%Y%m%dT%H%M%SZ") if c.get("creation_date_style") == "basic" else _iso(created)
        ctx = {"sessionIssuer": {"type": "Role", "principalId": role["id"], "arn": self.role_arn(rid),
                                 "accountId": role["account"], "userName": role["name"]},
               "attributes": {"creationDate": created_text, "mfaAuthenticated": "false"}}
        if c.get("source_identity"):
            ctx["sourceIdentity"] = c["source_identity"]
        ident = {"type": "AssumedRole", "principalId": f"{role['id']}:{session}",
                 "arn": self.session_arn(rid, session), "accountId": self.roles[c["role"]]["account"],
                 "accessKeyId": self.keys[cid], "sessionContext": ctx}
        state = (event or {}).get("render", {}).get("access_key")
        if state == "absent":
            del ident["accessKeyId"]
        elif state:
            ident["accessKeyId"] = "" if state == "empty" else None
        return ident

    def _base_record(self, e, ident, recipient):
        user = self._context_user(uses(e))
        return {"eventVersion": "1.08", "userIdentity": ident, "eventTime": _iso(self._time(e["t"]), e.get("tz")),
                "eventSource": "", "eventName": "", "awsRegion": e.get("region", "us-east-1"),
                "sourceIPAddress": e.get("ip", user["ip"]), "userAgent": e.get("agent", user["agent"]),
                "requestParameters": None, "responseElements": None, "requestID": self._uuid(),
                "eventID": self._uuid(), "readOnly": True, "eventType": "AwsApiCall", "managementEvent": True,
                "recipientAccountId": recipient, "eventCategory": "Management"}

    def call(self, e):
        service, _, api = e.get("api", "s3:ListBuckets").partition(":")
        ident = self.identity(e["credential"], e)
        rec = self._base_record(e, ident, ident["accountId"])
        rec["eventSource"], rec["eventName"] = f"{service}.amazonaws.com", api
        rec["readOnly"] = api.startswith(("List", "Get", "Describe", "Lookup"))
        return rec

    def assume_role(self, e):
        caller = self.identity(e["caller"], e)
        if e.get("issues"):
            c = self.led["credentials"][e["issues"]]
            rid, session, si = c["role"], self._label("session", c["session"]), c.get("source_identity")
        else:
            rid, session, si = e["role"], self._label("session", e["session"]), None
        role = self.roles[rid]
        rec = self._base_record(e, caller, caller["accountId"])
        rec.update(eventSource="sts.amazonaws.com", eventName="AssumeRole", readOnly=True)
        req = {"roleArn": self.role_arn(rid), "roleSessionName": session, "durationSeconds": 3600}
        if si:
            req["sourceIdentity"] = si
        rec["requestParameters"] = req
        key_cred = e.get("issues") or e.get("response_key_of")
        if e.get("outcome") == "failed":
            rec["errorCode"] = e.get("error_code", "AccessDenied")
            rec["errorMessage"] = f"User is not authorized to perform: sts:AssumeRole on resource: {self.role_arn(rid)}"
            key_cred = e.get("response_key_of")
        if key_cred:
            resp = {"credentials": {"accessKeyId": self.keys[key_cred], "sessionToken": TOKEN,
                                    "expiration": _expiration(self._time(e["t"] + 3600))},
                    "assumedRoleUser": {"assumedRoleId": f"{role['id']}:{session}",
                                        "arn": self.session_arn(rid, session)}}
            if si:
                resp["sourceIdentity"] = si
            if e.get("render", {}).get("issued_key") == "absent":
                del resp["credentials"]["accessKeyId"]
            rec["responseElements"] = resp
        rec["resources"] = [{"accountId": role["account"], "type": "AWS::IAM::Role", "ARN": self.role_arn(rid)}]
        if e.get("views") != "both_accounts":
            return [("caller", rec)]
        shared = self._uuid()
        rec["sharedEventID"] = shared
        owner = copy.deepcopy(rec)
        owner["userIdentity"] = {"type": "AWSAccount", "accountId": caller["accountId"]}
        if "principalId" in caller:
            owner["userIdentity"]["principalId"] = caller["principalId"]
        owner["eventID"] = self._uuid()
        owner["recipientAccountId"] = role["account"]
        for field, state in e.get("owner_view", {}).items():
            self._owner_change(owner["responseElements"], field, state, role, e)
        return [("caller", rec), ("owner", owner)]

    def _owner_change(self, resp, field, state, role, e):
        node, leaf = (resp["credentials"], "accessKeyId") if field == "issued_key" else (
            (resp["credentials"], "expiration") if field == "expiration" else (resp["assumedRoleUser"], "assumedRoleId"))
        if state == "absent":
            del node[leaf]
        elif field == "issued_key":
            node[leaf] = node[leaf][:4] + self._code(16)
        elif field == "expiration":
            node[leaf] = _expiration(self._time(e["t"] + 1800))
        else:
            node[leaf] = role["id"] + ":" + self._code(8, LOWER)

    def render(self):
        records, truth_events, truth_records = [], {}, {}
        for e in self.led["events"]:
            info = {"kind": e["kind"], "uses": uses(e), "event_ids": [], "logged": e.get("logged", True),
                    "t": e["t"], "declared": dict(e.get("render", {})), "conflict_copy": bool(e.get("conflict_copy"))}
            if e["kind"] == "assume_role":
                info.update(issues=e.get("issues"), outcome=e.get("outcome", "success"))
            truth_events[e["id"]] = info
            if not info["logged"]:
                continue
            views = [(None, self.call(e))] if e["kind"] == "call" else self.assume_role(e)
            for view, rec in views:
                info["event_ids"].append(rec["eventID"])
                meta = {"scenario": self.led["ledger"], "logical": e["id"], "view": view,
                        "identity_type": rec["userIdentity"]["type"], "uses": info["uses"]}
                truth_records[rec["eventID"]] = {"logical": e["id"], "view": view, "uses": info["uses"],
                                                 "identity_type": rec["userIdentity"]["type"]}
                for copy_n in range(e.get("deliveries", 1)):
                    records.append({**meta, "copy": copy_n, "conflict_copy": False, "record": copy.deepcopy(rec)})
                if e.get("conflict_copy"):
                    alt = copy.deepcopy(rec)
                    alt["userIdentity"]["accessKeyId"] = rec["userIdentity"]["accessKeyId"][:4] + self._code(16)
                    records.append({**meta, "copy": 0, "conflict_copy": True, "record": alt})
        creds = {}
        for cid, c in self.led["credentials"].items():
            if "user" in c:
                creds[cid] = {"kind": "user", "user": c["user"], "account": self.users[c["user"]]["account"],
                              "key": self.keys[cid]}
            else:
                creds[cid] = {"kind": "session", "role": c["role"], "account": self.roles[c["role"]]["account"],
                              "key": self.keys[cid], "issued_by": c.get("issued_by"),
                              "contradicted": bool(c.get("contradicted"))}
        truth = {"scenario": self.led["ledger"], "events": truth_events, "records": truth_records, "credentials": creds,
                 "users": {uid: {"arn": self.user_arn(uid), "account": u["account"], "principal_id": u["id"],
                                 "arns": sorted({self.user_arn(uid), self.user_arn(uid, u.get("renamed_at"))})}
                           for uid, u in self.users.items()},
                 "accounts": self.accounts}
        return records, truth


def render_suite(ledgers, seed, style="standard"):
    records, truth = [], {"render_seed": seed, "style": style, "scenarios": {}}
    for led in ledgers:
        recs, t = Renderer(led, seed, style).render()
        records.extend(recs)
        truth["scenarios"][led["ledger"]] = t
    return records, truth


def generate_cli(args):
    try:
        led = load_ledger(args.scenario)
        out = FreshDir(args.output)
    except (LedgerError, OutputError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    from .perturb import write_inputs
    records, truth = render_suite([led], args.seed)
    with out as tmp:
        (tmp / "inputs").mkdir()
        (tmp / "truth").mkdir()
        files = write_inputs(tmp / "inputs", {"events.json.gz": records})
        write_json(tmp / "truth" / "truth.json", truth)
        write_json(tmp / "truth" / "manifest.json", {"condition": "complete", "files": files,
                                                     "ledger": Path(args.scenario).name, "seed": args.seed})
    names = ", ".join(sorted(files))
    sys.stdout.write(f"wrote {len(records)} records to {out.target / 'inputs'} ({names}), truth kept in "
                     f"{out.target / 'truth'}\n")
    return 0
