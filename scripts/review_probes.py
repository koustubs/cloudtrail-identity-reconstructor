"""Small hand-built probes for the five review findings (F1-F5), run through the installed CLI.

Usage: python scripts/review_probes.py --bin .venv/bin --output out/probes
Writes the probe inputs and analyses under --output and prints a JSON summary of what was observed.
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ACCT, OTHER = "000123456789", "000999888777"
ROOT = Path(__file__).resolve().parent.parent


def user(name, pid, account=ACCT, arn_account=None):
    return {"type": "IAMUser", "principalId": pid, "arn": f"arn:aws:iam::{arn_account or account}:user/{name}",
            "accountId": account, "accessKeyId": "AKIAPROBE0000000001", "userName": name}


def session_identity(key, role="reader", session="s", account=ACCT):
    return {"type": "AssumedRole", "principalId": f"AROAPROBE00000000001:{session}",
            "arn": f"arn:aws:sts::{account}:assumed-role/{role}/{session}", "accountId": account, "accessKeyId": key,
            "sessionContext": {"sessionIssuer": {"type": "Role", "principalId": "AROAPROBE00000000001",
                                                 "arn": f"arn:aws:iam::{account}:role/{role}", "accountId": account,
                                                 "userName": role},
                               "attributes": {"creationDate": "2026-03-01T11:00:00Z", "mfaAuthenticated": "false"}}}


def record(eid, identity, t, source="s3.amazonaws.com", name="ListBuckets", **extra):
    rec = {"eventVersion": "1.08", "userIdentity": identity, "eventTime": t, "eventSource": source, "eventName": name,
           "awsRegion": "us-east-1", "sourceIPAddress": "192.0.2.1", "userAgent": "probe", "requestParameters": None,
           "responseElements": None, "eventID": eid, "readOnly": True, "eventType": "AwsApiCall",
           "recipientAccountId": identity.get("accountId")}
    rec.update(extra)
    return rec


def issuance(eid, caller, key, t, role="reader", session="s", account=ACCT, role_id=None, expiration=None, shared=None):
    resp = {"credentials": {"accessKeyId": key, "sessionToken": "synthetic-not-a-token",
                            "expiration": expiration or "Mar 1, 2026, 1:00:00 PM"},
            "assumedRoleUser": {"assumedRoleId": role_id or f"AROAPROBE00000000001:{session}",
                                "arn": f"arn:aws:sts::{account}:assumed-role/{role}/{session}"}}
    if key is None:
        del resp["credentials"]["accessKeyId"]
    rec = record(eid, caller, t, "sts.amazonaws.com", "AssumeRole",
                 requestParameters={"roleArn": f"arn:aws:iam::{account}:role/{role}", "roleSessionName": session},
                 responseElements=resp)
    rec["recipientAccountId"] = account
    if shared:
        rec["sharedEventID"] = shared
    return rec


def owner_view(rec, eid, **response):
    import copy
    out = copy.deepcopy(rec)
    caller = rec["userIdentity"]
    out["eventID"] = eid
    out["userIdentity"] = {"type": "AWSAccount", "principalId": caller["principalId"], "accountId": caller["accountId"]}
    out["recipientAccountId"] = rec["requestParameters"]["roleArn"].split(":")[4]
    for path, value in response.items():
        node = out["responseElements"]
        *parents, leaf = path.split("/")
        for p in parents:
            node = node[p]
        node[leaf] = value
    return out


class Runner:
    def __init__(self, bindir, out):
        self.cli = str(Path(bindir) / "p08-trace")
        self.out = out

    def analyse(self, name, records):
        d = self.out / name
        (d / "inputs").mkdir(parents=True)
        p = d / "inputs" / "records.json"
        p.write_text(json.dumps({"Records": records}, indent=1), encoding="utf-8")
        proc = subprocess.run([self.cli, "analyse", "--input", str(p), "--output", str(d / "analysis")],
                              capture_output=True, text=True)
        (d / "stderr.txt").write_text(proc.stderr, encoding="utf-8")
        a_path = d / "analysis" / "analysis.json"
        a = json.loads(a_path.read_text(encoding="utf-8")) if a_path.is_file() else None
        return proc, a


def origin(a, key):
    g = next((g for g in a["groups"] if g["access_key"] == key), None)
    return None if g is None else {"category": g["origin"]["category"], "reason": g["origin"]["reason"]}


def parents(a):
    return {v: (x["parent"].get("id") or x["parent"].get("reason")) for x in a["issuance_actions"] for v in x["views"]}


def f1(r):
    out = {}
    recs = [issuance("i-old", user("bob", "AIDABOBOLD0000000001"), "ASIAPROBEF1A0000001", "2026-03-01T12:00:00Z",
                     session="s1"),
            issuance("i-new", user("bob", "AIDABOBNEW0000000002"), "ASIAPROBEF1A0000002", "2026-03-01T12:10:00Z",
                     session="s2"),
            record("a-old", session_identity("ASIAPROBEF1A0000001", session="s1"), "2026-03-01T12:01:00Z"),
            record("a-new", session_identity("ASIAPROBEF1A0000002", session="s2"), "2026-03-01T12:11:00Z")]
    _, a = r.analyse("f1-recreated-user", recs)
    p = parents(a)
    out["recreated_same_arn"] = {"principal_nodes": len(a["principals"]),
                                 "same_parent_for_both": p["i-old"] == p["i-new"], "expected_principal_nodes": 2}
    recs = [issuance("i-before", user("bob", "AIDABOBSAME000000001"), "ASIAPROBEF1B0000001", "2026-03-01T12:00:00Z",
                     session="s1"),
            issuance("i-after", user("robert", "AIDABOBSAME000000001"), "ASIAPROBEF1B0000002", "2026-03-01T12:10:00Z",
                     session="s2"),
            record("b-1", session_identity("ASIAPROBEF1B0000001", session="s1"), "2026-03-01T12:01:00Z"),
            record("b-2", session_identity("ASIAPROBEF1B0000002", session="s2"), "2026-03-01T12:11:00Z")]
    _, a = r.analyse("f1-renamed-user", recs)
    p = parents(a)
    out["renamed_same_id"] = {"principal_nodes": len(a["principals"]),
                              "same_parent_for_both": p["i-before"] == p["i-after"], "expected_principal_nodes": 1}
    return out


def f2(r):
    out = {}
    caller = user("gina", "AIDAGINA000000000001")
    for label, matching_id, other_id in (("matching_view_sorts_first", "a-view", "b-view"),
                                         ("contradicting_view_sorts_first", "b-view", "a-view")):
        rec = issuance(matching_id, caller, "ASIAPROBEF20000001", "2026-03-01T12:00:00Z", account=OTHER,
                       shared="shared-f2")
        bad = owner_view(rec, other_id, **{"assumedRoleUser/assumedRoleId": "AROADIFFERENT0000001:s"})
        recs = [rec, bad, record("act", session_identity("ASIAPROBEF20000001", account=OTHER), "2026-03-01T12:01:00Z")]
        _, a = r.analyse(f"f2-{label.replace('_', '-')}", recs)
        out[f"assumed_role_id_differs_{label}"] = {**origin(a, "ASIAPROBEF20000001"), "expected": "CONFLICTED"}
    rec = issuance("x-view", caller, "ASIAPROBEF20000002", "2026-03-01T12:00:00Z", account=OTHER, shared="shared-f2b",
                   expiration="2026-03-01T13:00:00Z")
    bad = owner_view(rec, "y-view", **{"credentials/expiration": "2026-03-01T12:00:30Z"})
    recs = [rec, bad, record("act", session_identity("ASIAPROBEF20000002", account=OTHER), "2026-03-01T12:01:00Z")]
    _, a = r.analyse("f2-expiration-differs", recs)
    out["expiration_differs"] = {**origin(a, "ASIAPROBEF20000002"), "expected": "CONFLICTED"}
    rec = issuance("m-view", caller, "ASIAPROBEF20000003", "2026-03-01T12:00:00Z", account=OTHER, shared="shared-f2c")
    bad = owner_view(rec, "n-view", **{"credentials/accessKeyId": "ASIAPROBEF2XXXXXXX"})
    recs = [rec, bad, record("act", session_identity("ASIAPROBEF20000003", account=OTHER), "2026-03-01T12:01:00Z")]
    _, a = r.analyse("f2-issued-key-differs", recs)
    out["issued_key_differs"] = {**origin(a, "ASIAPROBEF20000003"), "expected": "CONFLICTED"}
    return out


def f3(r):
    out = {}
    caller = user("gina", "AIDAGINA000000000001")
    for label, t_iss, t_act, want in (("activity_half_second_after", "2026-03-01T12:00:00Z",
                                       "2026-03-01T12:00:00.500000Z", "EXACT_KEY_JOIN"),
                                      ("activity_half_second_before", "2026-03-01T12:00:00.500000Z",
                                       "2026-03-01T12:00:00Z", "CONFLICTED"),
                                      ("same_instant_with_offset", "2026-03-01T17:30:00+05:30",
                                       "2026-03-01T12:00:00Z", "EXACT_KEY_JOIN")):
        recs = [issuance("iss", caller, "ASIAPROBEF30000001", t_iss),
                record("act", session_identity("ASIAPROBEF30000001"), t_act)]
        _, a = r.analyse(f"f3-{label.replace('_', '-')}", recs)
        out[label] = {**origin(a, "ASIAPROBEF30000001"), "expected": want}
    recs = [issuance("iss", caller, None, "2026-03-01T12:00:00.500000Z"),
            record("act", session_identity("ASIAPROBEF30000002"), "2026-03-01T12:00:00Z")]
    _, a = r.analyse("f3-keyless-issuance-after-activity", recs)
    out["keyless_issuance_after_activity"] = {**origin(a, "ASIAPROBEF30000002"), "expected": "UNRESOLVED"}
    recs = [record("late", session_identity("ASIAPROBEF30000003"), "2026-03-01T12:00:00.250Z"),
            record("early", session_identity("ASIAPROBEF30000003"), "2026-03-01T12:00:00Z"),
            record("fine", session_identity("ASIAPROBEF30000003"), "2026-03-01T12:00:01.1234567Z")]
    _, a = r.analyse("f3-window-and-precision", recs)
    evs = {e["event_id"]: e["event_time"] for e in a["events"]}
    out["window"] = {"first": a["window"]["first_event_time"], "last": a["window"]["last_event_time"],
                     "expected_first": "the early record", "early": evs["early"]}
    out["nanosecond_input"] = {"input": "2026-03-01T12:00:01.1234567Z", "normalised": evs["fine"]}
    return out


def f5(r):
    out = {}
    for label, t in (("lower_bound", "0001-01-01T00:00:00+01:00"), ("upper_bound", "9999-12-31T23:59:59-01:00")):
        recs = [record("bad", session_identity("ASIAPROBEF50000001"), t),
                record("good", session_identity("ASIAPROBEF50000001"), "2026-03-01T12:00:00Z")]
        proc, a = r.analyse(f"f5-{label.replace('_', '-')}", recs)
        out[label] = {"event_time": t, "exit_code": proc.returncode, "analysis_written": a is not None,
                      "traceback": "Traceback" in proc.stderr,
                      "state": a["completeness"]["state"] if a else None,
                      "rejected_by_code": a["counts"]["rejected_by_code"] if a else None,
                      "valid_record_kept": bool(a) and any(e["event_id"] == "good" for e in a["events"])}
    return out


def manifest(root):
    files = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.name != "MANIFEST.json":
            data = p.read_bytes()
            files[p.relative_to(root).as_posix()] = {"sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
    (root / "MANIFEST.json").write_text(json.dumps({"files": files}, indent=1) + "\n", encoding="utf-8")


def f4(r, suite, contract):
    out = {}
    base = r.out / "f4-evaluation"
    env = dict(os.environ, P08_SKIP_SCALE="1")
    proc = subprocess.run([r.cli, "evaluate", "--suite", str(suite), "--output", str(base)], capture_output=True,
                          text=True, env=env)
    out["evaluate_exit"] = proc.returncode

    def tamper(label, change):
        d = r.out / f"f4-{label}"
        shutil.copytree(base, d)
        p = d / "conditions" / "complete" / "analysis" / "analysis.json"
        a = json.loads(p.read_text(encoding="utf-8"))
        change(a)
        p.write_text(json.dumps(a, indent=1), encoding="utf-8")
        manifest(d)
        res = r.out / f"f4-{label}-check.json"
        proc = subprocess.run([r.cli, "check-evidence", "--evidence", str(d), "--output", str(res), "--contract",
                               str(contract)], capture_output=True, text=True)
        rep = json.loads(res.read_text(encoding="utf-8"))
        shutil.rmtree(d)
        return {"exit_code": proc.returncode, "passed": rep["checks"] - rep["failed"], "checks": rep["checks"],
                "expected": "a failed check and exit 1"}

    def account_and_id(a):
        a["principals"][0]["account"] = "999999999999"
        a["principals"][0]["recorded_principal_id"] = "AIDAFORGED00000000001"

    def arn(a):
        p = a["principals"][0]
        key = "arn" if "arn" in p else "arns"
        p[key] = "arn:aws:iam::999999999999:user/forged" if key == "arn" else ["arn:aws:iam::999999999999:user/forged"]

    def parent_endpoint(a):
        links = [x for x in a["links"] if x["kind"] == "parent" and x["from"] in {p["principal_id"]
                                                                                  for p in a["principals"]}]
        groups = [x for x in a["links"] if x["kind"] == "parent" and x["from"] not in {p["principal_id"]
                                                                                       for p in a["principals"]}]
        links[0]["from"] = groups[0]["from"]

    for label, change in (("account-and-principal-id", account_and_id), ("arn", arn),
                          ("parent-endpoint", parent_endpoint)):
        out[label] = tamper(label, change)
    shutil.rmtree(base)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="folder holding the installed p08-trace")
    ap.add_argument("--output", required=True)
    ap.add_argument("--suite", default=str(ROOT / "lab" / "scenarios" / "suite-v1.json"))
    ap.add_argument("--contract", default=str(ROOT / "lab" / "contracts" / "contract-v1.json"))
    args = ap.parse_args()
    out = Path(os.path.abspath(args.output))
    out.mkdir(parents=True, exist_ok=False)
    r = Runner(args.bin, out)
    proc = subprocess.run([str(Path(args.bin) / "python"), "-c",
                           "import json; from p08_trace.analyse import build_info; print(json.dumps(build_info()))"],
                          capture_output=True, text=True)
    result = {"tool": json.loads(proc.stdout or "{}"), "F1": f1(r), "F2": f2(r), "F3": f3(r), "F5": f5(r),
              "F4": f4(r, args.suite, args.contract)}
    (out / "probes.json").write_text(json.dumps(result, indent=1) + "\n", encoding="utf-8")
    sys.stdout.write(json.dumps(result, indent=1) + "\n")


if __name__ == "__main__":
    main()
