import json
import re
from pathlib import Path

KINDS = {"call", "assume_role"}
FIELD_STATES = {"absent", "empty", "null"}
RENDER_FIELDS = {"access_key", "issued_key", "principal_id"}
OWNER_VIEW = {"issued_key": {"absent", "different"}, "expiration": {"absent", "different"},
              "assumed_role_id": {"different"}}
ZONE = re.compile(r"[+-]\d{2}:\d{2}")


class LedgerError(ValueError):
    pass


def load_ledger(path):
    path = Path(path)
    try:
        led = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise LedgerError(f"cannot read ledger {path}: {exc}") from None
    validate(led, path.name)
    return led


def validate(led, name="ledger"):
    def need(cond, msg):
        if not cond:
            raise LedgerError(f"{name}: {msg}")

    for key in ("ledger", "accounts", "users", "roles", "credentials", "events"):
        need(key in led, f"missing {key}")
    accounts = set(led["accounts"])
    for uid, u in led["users"].items():
        need(u.get("account") in accounts, f"user {uid} has unknown account")
        if "same_name_as" in u:
            other = led["users"].get(u["same_name_as"], {})
            need(other.get("account") == u["account"] and u["same_name_as"] != uid,
                 f"user {uid} same_name_as needs another user in the same account")
        if "renamed" in u:
            r = u["renamed"]
            need(isinstance(r, dict) and _number(r.get("t")) and isinstance(r.get("to"), str) and r["to"],
                 f"user {uid} renamed needs t and to")
    for rid, r in led["roles"].items():
        need(r.get("account") in accounts, f"role {rid} has unknown account")
        need(str(r.get("path", "/")).startswith("/") and str(r.get("path", "/")).endswith("/"), f"role {rid} path")
    events = {e["id"]: e for e in led["events"]}
    need(len(events) == len(led["events"]), "duplicate event ids")
    for cid, c in led["credentials"].items():
        need(("user" in c) != ("role" in c), f"credential {cid} needs exactly one of user or role")
        if "user" in c:
            need(c["user"] in led["users"], f"credential {cid} unknown user")
        else:
            need(c["role"] in led["roles"], f"credential {cid} unknown role")
            need(isinstance(c.get("session"), str) and c["session"], f"credential {cid} needs a session")
            issued = c.get("issued_by")
            need(issued is None or events.get(issued, {}).get("issues") == cid, f"credential {cid} issued_by mismatch")
    for e in led["events"]:
        need(e.get("kind") in KINDS, f"event {e.get('id')} kind")
        need(_number(e.get("t")), f"event {e['id']} needs a number t")
        need("tz" not in e or (isinstance(e["tz"], str) and ZONE.fullmatch(e["tz"])), f"event {e['id']} tz")
        if e["kind"] == "call":
            need(e.get("credential") in led["credentials"], f"event {e['id']} unknown credential")
        else:
            need(e.get("caller") in led["credentials"], f"event {e['id']} unknown caller")
            if e.get("issues") is not None:
                need(led["credentials"].get(e["issues"], {}).get("issued_by") == e["id"], f"event {e['id']} issues")
            else:
                need(e.get("outcome") == "failed", f"event {e['id']} without issues must be a failed call")
                need(e.get("role") in led["roles"] and e.get("session"), f"event {e['id']} failed call needs role, session")
            if e.get("views"):
                tgt = led["roles"][led["credentials"][e["issues"]]["role"]]["account"]
                need(e["views"] == "both_accounts" and tgt != caller_account(led, e["caller"]),
                     f"event {e['id']} both_accounts needs a cross-account issuance")
        for field, state in e.get("render", {}).items():
            need(field in RENDER_FIELDS and state in FIELD_STATES, f"event {e['id']} render")
        for field, state in e.get("owner_view", {}).items():
            need(e.get("views") == "both_accounts" and state in OWNER_VIEW.get(field, ()), f"event {e['id']} owner_view")
        if e.get("caller_arn_account"):
            need(e["kind"] == "assume_role" and e["caller_arn_account"] in accounts, f"event {e['id']} caller_arn_account")
        if e.get("assert_role"):
            need(e["assert_role"] in led["roles"], f"event {e['id']} assert_role")


def _number(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0


def caller_account(led, cred_id):
    c = led["credentials"][cred_id]
    if "user" in c:
        return led["users"][c["user"]]["account"]
    return led["roles"][c["role"]]["account"]


def uses(event):
    return event["credential"] if event["kind"] == "call" else event["caller"]
