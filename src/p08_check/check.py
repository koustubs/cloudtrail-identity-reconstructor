"""Data-only checker for a retained evaluation run. It shares no code with the analyser or the lab."""
import gzip
import hashlib
import json
import os
import stat
import sys
import tempfile
from collections import Counter
from math import comb
from pathlib import Path, PurePosixPath

STS = "sts.amazonaws.com"


class Report:
    def __init__(self):
        self.items = []

    def check(self, name, ok, reason=None):
        self.items.append({"check": name, "passed": bool(ok), "reason": None if ok else reason})
        return ok

    @property
    def failed(self):
        return [i for i in self.items if not i["passed"]]


def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def load(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def pointer(doc, ptr):
    if ptr == "":
        return True, doc
    node = doc
    for raw in ptr.lstrip("/").split("/"):
        key = raw.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and key in node:
            node = node[key]
        elif isinstance(node, list) and key.isdigit() and int(key) < len(node):
            node = node[int(key)]
        else:
            return False, None
    return True, node


def safe_rel(rel):
    p = PurePosixPath(rel)
    return not p.is_absolute() and ".." not in p.parts and rel == p.as_posix() and "\\" not in rel


class Inputs:
    """Find a supplied record by input hash and position, reading each retained file once."""

    def __init__(self, folder):
        self.by_hash = {}
        self.cache = {}
        if folder.is_dir():
            for p in sorted(folder.iterdir()):
                if p.is_file():
                    self.by_hash[sha(p)] = p

    def record(self, occ):
        p = self.by_hash.get(occ["input_sha256"])
        if p is None:
            return None
        if p not in self.cache:
            data = p.read_bytes()
            if data[:2] == b"\x1f\x8b":
                data = gzip.decompress(data)
            self.cache[p] = data
        data = self.cache[p]
        try:
            if "line" in occ:
                lines = data.split(b"\n")
                if occ["line"] - 1 >= len(lines):
                    return None
                return json.loads(lines[occ["line"] - 1].decode("utf-8"))
            ok, rec = pointer(json.loads(data.decode("utf-8")), occ["pointer"])
            return rec if ok else None
        except (ValueError, UnicodeDecodeError):
            return None


def check_tree(root, rep):
    manifest_path = root / "MANIFEST.json"
    if not rep.check("manifest present", manifest_path.is_file(), "MANIFEST.json is missing"):
        return None
    manifest = load(manifest_path)["files"]
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        for name in dirnames + filenames:
            p = Path(dirpath) / name
            if os.path.islink(p):
                rep.check(f"no symlink {p.relative_to(root)}", False, "symlinks are not allowed in evidence")
    seen = set()
    bad_hash, missing, unsafe = [], [], []
    for rel, info in manifest.items():
        if not safe_rel(rel):
            unsafe.append(rel)
            continue
        p = root / rel
        try:
            st = os.lstat(p)
        except OSError:
            missing.append(rel)
            continue
        if not stat.S_ISREG(st.st_mode) or sha(p) != info["sha256"] or st.st_size != info["bytes"]:
            bad_hash.append(rel)
        seen.add(rel)
    present = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()} - {"MANIFEST.json"}
    rep.check("manifest paths are safe", not unsafe, f"unsafe paths: {unsafe[:5]}")
    rep.check("every listed file exists", not missing, f"missing: {missing[:5]}")
    rep.check("every file matches its hash", not bad_hash, f"changed: {bad_hash[:5]}")
    rep.check("no unlisted files", present <= seen, f"unlisted: {sorted(present - seen)[:5]}")
    return manifest


def check_contract(root, run, contract_path, rep):
    folder = root / "suite"
    contract_file, suite_file = folder / run.get("contract_file", "?"), folder / run.get("suite_file", "?")
    if not rep.check("contract and suite retained with run", contract_file.is_file() and suite_file.is_file(),
                     "the run's contract or suite file is missing"):
        return None
    contract, suite = load(contract_file), load(suite_file)
    rep.check("contract hash matches run.json", sha(contract_file) == run["contract_sha256"],
              "contract was changed after the run")
    if contract_path:
        rep.check("contract equals the required contract", Path(contract_path).read_bytes() == contract_file.read_bytes(),
                  "this run was not made under the required contract")
    names = {"suite": suite_file.name, "expectations": Path(suite["expectations"]).name,
             "robustness": Path(suite["robustness"]).name, "scale": Path(suite["scale"]["spec"]).name}
    for key, digest in contract["pinned_sha256"].items():
        name = Path(key.split(":", 1)[1]).name if key.startswith("ledger:") else names.get(key, "?")
        path = folder / name
        rep.check(f"pinned {key}", path.is_file() and sha(path) == digest, f"{key} differs from the contract pin")
    dirs = sorted(p.name for p in (root / "conditions").iterdir()) if (root / "conditions").is_dir() else []
    rep.check("condition inventory matches contract", sorted(contract["conditions"]) == dirs == sorted(run["conditions"]),
              f"contract {len(contract['conditions'])}, folders {len(dirs)}, run.json {len(run['conditions'])}")
    rdirs = sorted(p.name for p in (root / "robustness").iterdir()) if (root / "robustness").is_dir() else []
    rep.check("robustness inventory matches contract", sorted(contract["robustness_cases"]) == rdirs,
              f"expected {contract['robustness_cases']}, found {rdirs}")
    for cid in contract["conditions"]:
        for f in contract["condition_files"]:
            rep.check(f"{cid}/{f} present", (root / "conditions" / cid / f).is_file(), "required file missing")
    for case in contract["robustness_cases"]:
        for f in contract["robustness_files"]:
            rep.check(f"robustness/{case}/{f} present", (root / "robustness" / case / f).is_file(),
                      "required file missing")
    for f in contract["run_files"]:
        rep.check(f"{f} present", (root / f).is_file(), "required file missing")
    return contract, suite


def check_evidence_links(cid, a, inputs, rep):
    v2 = a.get("schema") == V2
    groups = {g["group_id"]: g for g in a["groups"]}
    actions = {x["action_id"]: x for x in a["issuance_actions"]}
    principals = {p["principal_id"]: p for p in a["principals"]}
    conflicted = {c["event_id"] for c in a["conflicts"]}
    problems = []

    def raw_of(ev):
        rec = inputs.record(ev["occurrence"])
        if rec is None:
            problems.append(f"cannot find record for {ev['event_id']} in retained inputs")
            return None
        if rec.get("eventID") != ev["event_id"]:
            problems.append(f"occurrence of {ev['event_id']} points at {rec.get('eventID')}")
            return None
        found, value = pointer(rec, ev["pointer"])
        if not found or value != ev["value"]:
            problems.append(f"{ev['event_id']}{ev['pointer']} is {value!r} in the input, report says {ev['value']!r}")
        return rec

    def cited(link):
        return {(e["event_id"], e["pointer"]): e["value"] for e in link["evidence"]}

    for e in (x for link in a["links"] for x in link["evidence"]):
        if e["event_id"] in conflicted:
            problems.append(f"conflicted event {e['event_id']} used as evidence")
    owner = Counter(e for g in groups.values() for e in g["members"])
    linked = Counter((x["from"], x["to"]) for x in a["links"] if x["kind"] == "membership")
    for g in groups.values():
        if conflicted & set(g["members"]):
            problems.append(f"group {g['group_id']} contains a conflicted event")
        for e in g["members"]:
            if owner[e] > 1:
                problems.append(f"event {e} is listed in more than one group")
            if linked[(e, g["group_id"])] != 1:
                problems.append(f"member {e} of {g['group_id']} has no single cited R1 membership link")
    origin_links = set()
    for link in a["links"]:
        recs = {e["event_id"]: raw_of(e) for e in link["evidence"]}
        c = cited(link)
        if link["kind"] == "membership":
            g = groups.get(link["to"])
            ok = g is not None and link["from"] in g["members"] and link["category"] == "EXACT_KEY_JOIN" and c == {
                (link["from"], "/userIdentity/type"): "AssumedRole",
                (link["from"], "/userIdentity/accountId"): g["account"],
                (link["from"], "/userIdentity/accessKeyId"): g["access_key"]}
            if not ok:
                problems.append(f"membership {link['from']} -> {link['to']} does not cite the R1 fields")
        elif link["kind"] == "origin":
            g, act = groups.get(link["to"]), actions.get(link["from"])
            origin_links.add(link["to"])
            if g is None or act is None or link["category"] != "EXACT_KEY_JOIN":
                problems.append(f"origin link {link['from']} -> {link['to']} has unknown ends")
                continue
            occ = {e["event_id"]: e["occurrences"][0] for e in a["events"]}
            key_ptr = "/responseElements/credentials/accessKeyId"
            keyed, all_accounts = 0, set()
            for view in act["views"]:
                rec = recs.get(view) or (inputs.record(occ[view]) if view in occ else None)
                if rec is None:
                    problems.append(f"origin {link['to']} view {view} is not in the retained inputs")
                    continue
                found, raw_key = pointer(rec, key_ptr)
                if isinstance(raw_key, str) and raw_key:
                    if c.get((view, key_ptr)) != g["access_key"]:
                        problems.append(f"origin {link['to']} view {view} carries an issued key it does not cite")
                    keyed += 1
                elif (view, key_ptr) in c:
                    problems.append(f"origin {link['to']} cites an issued key view {view} does not have")
                if rec.get("eventSource") != STS or rec.get("eventName") != "AssumeRole" or rec.get("errorCode"):
                    problems.append(f"origin {link['to']} view {view} is not a successful sts AssumeRole")
                targets = [c.get((view, p)) for p in ("/responseElements/assumedRoleUser/arn", "/requestParameters/roleArn")]
                accounts = {t.split(":")[4] for t in targets if isinstance(t, str) and t.count(":") >= 5}
                all_accounts |= accounts
                if not accounts <= {g["account"]}:
                    problems.append(f"origin {link['to']} target account {accounts} is not {g['account']}")
            if not keyed or all_accounts != {g["account"]}:
                problems.append(f"origin {link['to']} has no view citing the issued key and target account")
            members = [k for k in c if k[0] in g["members"]]
            if {p for _, p in members} != {"/userIdentity/accountId", "/userIdentity/accessKeyId"} or any(
                    c[k] != (g["account"] if k[1].endswith("accountId") else g["access_key"]) for k in members):
                problems.append(f"origin {link['to']} does not cite a member's caller key fields")
            if g["origin"]["category"] != "EXACT_KEY_JOIN" or g["origin"].get("action_id") != act["action_id"]:
                problems.append(f"group {g['group_id']} origin does not agree with its link")
        elif link["kind"] == "parent":
            act = actions.get(link["to"])
            if act is None or link["category"] != "DIRECT_FIELD":
                problems.append(f"parent link to {link['to']} has unknown ends")
                continue
            view = next(iter({k[0] for k in c}), None)
            if view not in act["views"]:
                problems.append(f"parent of {link['to']} cites {view}, which is not one of its views")
            if link["from"] in groups:
                g = groups[link["from"]]
                want = {(view, "/userIdentity/type"): "AssumedRole", (view, "/userIdentity/accountId"): g["account"],
                        (view, "/userIdentity/accessKeyId"): g["access_key"]}
                if c != want:
                    problems.append(f"parent group of {link['to']} is not cited from the caller key fields")
                if c.get((view, "/userIdentity/accessKeyId")) == act.get("issued_key") and act.get("issued_key"):
                    problems.append(f"parent of {link['to']} uses the issued key, not the caller key")
            elif link["from"] in principals:
                problems.extend(principal_parent(principals[link["from"]], view, c, recs.get(view), v2))
            else:
                problems.append(f"parent {link['from']} is not a known group or principal")
        else:
            problems.append(f"unknown link kind {link['kind']}")
    for g in groups.values():
        if g["origin"]["category"] == "EXACT_KEY_JOIN" and g["group_id"] not in origin_links:
            problems.append(f"group {g['group_id']} claims an exact origin with no cited link")
    rep.check(f"{cid}: every cited field resolves and fits its rule", not problems, "; ".join(problems[:8]))
    bad = principal_nodes(a, inputs, v2)
    rep.check(f"{cid}: principal nodes match the raw caller records", not bad, "; ".join(bad[:8]))
    bad = structure(a)
    rep.check(f"{cid}: parents, actions and chains agree", not bad, "; ".join(bad[:8]))


V2 = "p08-trace/analysis/v2"
USER_POINTERS = ("/userIdentity/type", "/userIdentity/accountId", "/userIdentity/principalId", "/userIdentity/arn")


def principal_parent(p, view, c, rec, v2):
    """A parent link from an IAMUser node must cite that node's identity from the caller record."""
    out = []
    ui = rec.get("userIdentity") if isinstance(rec, dict) else None
    if not isinstance(ui, dict) or ui.get("type") != "IAMUser":
        return [f"principal parent {p['principal_id']} is not cited from an IAMUser record"]
    if v2:
        want = {(view, "/userIdentity/type"): "IAMUser", (view, "/userIdentity/accountId"): p["account"],
                (view, "/userIdentity/principalId"): p["recorded_principal_id"]}
        if ui.get("arn"):
            want[(view, "/userIdentity/arn")] = ui["arn"]
        if c != want:
            out.append(f"parent {p['principal_id']} of view {view} does not cite exactly the type, account, "
                       f"principalId and arn of the caller")
        if ui.get("arn") and ui["arn"] not in p["arns"]:
            out.append(f"principal {p['principal_id']} does not list the arn its caller record shows")
        if view not in p["events"]:
            out.append(f"principal {p['principal_id']} does not list {view} as one of its records")
    else:
        if c.get((view, "/userIdentity/type")) != "IAMUser" or c.get((view, "/userIdentity/accountId")) != p["account"]:
            out.append(f"parent {p['principal_id']} of view {view} does not cite the caller type and account")
        if not ({(view, "/userIdentity/arn"), (view, "/userIdentity/principalId")} & set(c)):
            out.append(f"parent {p['principal_id']} of view {view} cites neither arn nor principalId")
    if ui.get("accountId") != p["account"] or ui.get("principalId") != p["recorded_principal_id"]:
        out.append(f"principal {p['principal_id']} account or principalId differs from caller record {view}")
    if not v2 and ui.get("arn") != p.get("arn"):
        out.append(f"principal {p['principal_id']} arn differs from caller record {view}")
    return out


def principal_nodes(a, inputs, v2):
    """Every node field must come from the raw records it lists, and one recorded identity is one node."""
    if not v2:
        return []
    out = []
    occ = {e["event_id"]: e["occurrences"][0] for e in a["events"]}
    seen = Counter((p["account"], p["recorded_principal_id"]) for p in a["principals"])
    out += [f"identity {k} is split over {n} principal nodes" for k, n in seen.items() if n > 1]
    for p in a["principals"]:
        if not p["recorded_principal_id"] or not p["events"]:
            out.append(f"principal {p['principal_id']} has no recorded principalId or no records")
            continue
        arns, names = set(), set()
        for eid in p["events"]:
            rec = inputs.record(occ[eid]) if eid in occ else None
            ui = rec.get("userIdentity") if isinstance(rec, dict) else None
            if not isinstance(ui, dict) or rec.get("eventID") != eid:
                out.append(f"principal {p['principal_id']} lists {eid}, which is not in the retained inputs")
                continue
            if (ui.get("type"), ui.get("accountId"), ui.get("principalId")) != (
                    "IAMUser", p["account"], p["recorded_principal_id"]):
                out.append(f"principal {p['principal_id']} does not match the caller identity of {eid}")
            arns.update([ui["arn"]] if ui.get("arn") else [])
            names.update([ui["userName"]] if ui.get("userName") else [])
        if sorted(arns) != p["arns"] or sorted(names) != p["user_names"]:
            out.append(f"principal {p['principal_id']} arns or user names are not the ones its records show")
    return out


def structure(a):
    """Parent links, action parent fields, principal nodes and group chains have to describe one graph."""
    out = []
    groups = {g["group_id"]: g for g in a["groups"]}
    actions = {x["action_id"]: x for x in a["issuance_actions"]}
    principals = {p["principal_id"]: p for p in a["principals"]}
    parent_links = Counter((x["from"], x["to"]) for x in a["links"] if x["kind"] == "parent")
    origin_links = {(x["from"], x["to"]) for x in a["links"] if x["kind"] == "origin"}
    per_action = Counter(to for _, to in parent_links.elements())
    for aid, act in actions.items():
        p = act.get("parent", {})
        if p.get("kind") in ("principal", "group"):
            pool = principals if p["kind"] == "principal" else groups
            if p["id"] not in pool or parent_links[(p["id"], aid)] != 1 or per_action[aid] != 1:
                out.append(f"action {aid} parent {p.get('id')} has no single matching parent link")
        elif per_action[aid]:
            out.append(f"action {aid} has a parent link but says its parent is {p.get('category')}")
    for (frm, to) in parent_links:
        if to not in actions:
            out.append(f"parent link to unknown action {to}")
    used = {frm for frm, _ in parent_links}
    out += [f"principal {pid} is not the parent of any action" for pid in principals if pid not in used]
    chains = {c["group_id"]: c for c in a["chains"]}
    for gid, g in groups.items():
        ch = g.get("chain", {})
        if chains.get(gid) != {"group_id": gid, **ch}:
            out.append(f"chain of {gid} differs between the group and the chain list")
        nodes = ch.get("nodes", [])
        if not nodes or nodes[-1] != gid:
            out.append(f"chain of {gid} does not end at the group")
            continue
        for x, y in zip(nodes, nodes[1:]):
            if y in groups and (x, y) not in origin_links:
                out.append(f"chain of {gid} has {x} -> {y} with no origin link")
            elif y in actions and parent_links[(x, y)] != 1:
                out.append(f"chain of {gid} has {x} -> {y} with no parent link")
            elif y not in groups and y not in actions:
                out.append(f"chain of {gid} has an edge into {y}, which is not a group or action")
        if ch.get("hops") != sum(1 for n in nodes if n in actions):
            out.append(f"chain of {gid} hop count is wrong")
        if ch.get("status") == "complete" and nodes[0] not in principals:
            out.append(f"chain of {gid} is complete but does not start at a principal")
        if ch.get("status") != "complete" and nodes[0] in principals:
            out.append(f"chain of {gid} reaches a principal but is not marked complete")
    return out


class Truth:
    """Maps analysis nodes to ledger names. Users map by (account, principal id); truth files written before
    principal ids were recorded (v1) map by ARN, which is only sound because v1 ledgers never reuse or rename one."""

    def __init__(self, truth, a):
        self.t = truth
        self.event = {}
        self.user_key = {}
        users = [(s, uid, u) for s, sc in truth["scenarios"].items() for uid, u in sc["users"].items()]
        self.by_principal_id = all("principal_id" in u for _, _, u in users)
        for s, sc in truth["scenarios"].items():
            for eid, r in sc["records"].items():
                self.event[eid] = (s, r)
        for s, uid, u in users:
            key = (u["account"], u["principal_id"]) if self.by_principal_id else u["arn"]
            self.user_key[key] = None if key in self.user_key else (s, uid)
        self.groups = {g["group_id"]: g for g in a["groups"]}
        self.actions = {x["action_id"]: x for x in a["issuance_actions"]}
        self.principals = {p["principal_id"]: p for p in a["principals"]}

    def scenario(self, ids):
        return next((self.event[e][0] for e in ids if e in self.event), None)

    def cred(self, gid):
        found = {(self.event[e][0], self.event[e][1]["uses"]) for e in self.groups[gid]["members"] if e in self.event}
        return found.pop()[1] if len(found) == 1 else None

    def issuance(self, aid):
        found = {(self.event[e][0], self.event[e][1]["logical"]) for e in self.actions[aid]["views"] if e in self.event}
        return found.pop()[1] if len(found) == 1 else None

    def name(self, node):
        if node in self.groups:
            return self.cred(node)
        if node in self.actions:
            return self.issuance(node)
        if node in self.principals:
            p = self.principals[node]
            hit = self.user_key.get((p["account"], p["recorded_principal_id"]) if self.by_principal_id else p.get("arn"))
            return hit[1] if hit else None
        return None


def pairs(pred, true):
    joint, a, b = Counter(), Counter(), Counter()
    for item, label in true.items():
        b[label] += 1
        if pred.get(item) is not None:
            a[pred[item]] += 1
            joint[(pred[item], label)] += 1
    tp = sum(comb(n, 2) for n in joint.values())
    pp = sum(comb(n, 2) for n in a.values())
    tt = sum(comb(n, 2) for n in b.values())
    return {"items": len(true), "grouped_items": sum(a.values()), "true_pairs": tt, "predicted_pairs": pp,
            "correct_pairs": tp, "false_merge_pairs": pp - tp, "false_split_pairs": tt - tp}


def recompute(a, truth, manifest):
    T = Truth(truth, a)
    removed = {r["event_id"] for r in manifest["removed"]}
    changed = {(c["event_id"], c["field"]) for c in manifest["field_changes"]}
    member = {e: gid for gid, g in T.groups.items() for e in g["members"]}
    base = {}
    for e in a["events"]:
        f = e["fields"]
        if f.get("identity_type") == "AssumedRole":
            base[e["event_id"]] = (f["account"], f["arn"]) if f.get("account") and f.get("arn") else None
    out, all_true, all_main, all_base = {}, {}, {}, {}
    for s, sc in truth["scenarios"].items():
        ev, creds, recs = sc["events"], sc["credentials"], sc["records"]
        items = [e for e, r in recs.items() if r["identity_type"] == "AssumedRole" and e not in removed]
        true = {e: recs[e]["uses"] for e in items}
        all_true.update({e: (s, v) for e, v in true.items()})
        all_main.update({e: member.get(e) for e in items})
        all_base.update({e: base.get(e) for e in items})
        kept = lambda lid: ev[lid]["logged"] and any(x not in removed for x in ev[lid]["event_ids"])
        caller_kept = lambda lid: any(x not in removed and recs[x]["view"] != "owner" for x in ev[lid]["event_ids"])
        key_ok = lambda lid, field: field not in ev[lid]["declared"] and not any((x, field) in changed
                                                                                 for x in ev[lid]["event_ids"])

        def cred_obs(cid):
            c = creds[cid]
            i = c.get("issued_by")
            return (c["kind"] == "session" and i is not None and not c["contradicted"] and ev[i]["outcome"] == "success"
                    and kept(i) and key_ok(i, "issued_key") and not ev[i]["conflict_copy"])

        def event_obs(eid):
            info = ev[recs[eid]["logical"]]
            return key_ok(recs[eid]["logical"], "access_key") and (eid, "access_key") not in changed and not info["conflict_copy"]

        used = set(true.values())
        edges = {cid: c["issued_by"] for cid, c in creds.items() if c["kind"] == "session" and c.get("issued_by")}
        eligible = {c: i for c, i in edges.items() if c in used and kept(i)}
        pred = [(T.cred(l["to"]), T.issuance(l["from"])) for l in a["links"]
                if l["kind"] == "origin" and T.scenario(T.groups[l["to"]]["members"]) == s]
        good = [p for p in pred if p[0] is not None and edges.get(p[0]) == p[1] and p[1] is not None]
        origin = {"true_edges": len(edges), "eligible_edges": len(eligible),
                  "lost_no_retained_activity": sum(1 for c in edges if c not in used),
                  "lost_issuance_record": sum(1 for c, i in edges.items() if c in used and not kept(i)),
                  "predicted": len(pred), "tp": len(good), "fp": len(pred) - len(good),
                  "fn": len(eligible) - len({c for c, _ in good})}
        tparents = {}
        for lid, info in ev.items():
            if info["kind"] == "assume_role" and info["outcome"] == "success" and info["logged"]:
                c = creds[info["uses"]]
                tparents[lid] = ("user", c["user"]) if c["kind"] == "user" else ("cred", info["uses"])
        pel = {lid for lid in tparents if kept(lid) and caller_kept(lid)}
        ppred, phit = 0, set()
        pgood = 0
        for l in a["links"]:
            if l["kind"] != "parent" or T.scenario(T.actions[l["to"]]["views"]) != s:
                continue
            ppred += 1
            lid = T.issuance(l["to"])
            got = ("cred", T.cred(l["from"])) if l["from"] in T.groups else ("user", T.name(l["from"]))
            if lid is not None and tparents.get(lid) == got:
                pgood += 1
                phit.add(lid)
        parent = {"true_edges": len(tparents), "eligible_edges": len(pel), "predicted": ppred, "tp": pgood,
                  "fp": ppred - pgood, "fn": len(pel) - len(phit)}
        cov = Counter()
        for e in items:
            cid = recs[e]["uses"]
            issuer = creds[cid].get("issued_by")
            if not issuer:
                continue
            gid = member.get(e)
            o = T.groups[gid]["origin"] if gid else {}
            right = bool(gid and o["category"] == "EXACT_KEY_JOIN" and T.cred(gid) == cid
                         and T.issuance(o["action_id"]) == issuer)
            cov["visible_of"] += 1
            cov["visible_correct"] += right
            if event_obs(e) and cred_obs(cid):
                cov["observable_of"] += 1
                cov["observable_correct"] += right
            chain, cur, rooted = [cid], cid, False
            while True:
                i = creds[cur].get("issued_by")
                if not i:
                    break
                chain.insert(0, i)
                caller = ev[i]["uses"]
                if creds[caller]["kind"] == "user":
                    chain.insert(0, creds[caller]["user"])
                    rooted = True
                    break
                chain.insert(0, caller)
                cur = caller
                if len(chain) > 20:
                    break
            got = T.groups[gid]["chain"] if gid and T.cred(gid) == cid else None
            chain_ok = bool(rooted and got and got["status"] == "complete" and [T.name(n) for n in got["nodes"]] == chain)
            cov["chain_visible_of"] += 1
            cov["chain_visible_correct"] += chain_ok
            sessions = [n for n in chain if n in creds and creds[n]["kind"] == "session"]
            issuances = [n for n in chain if n in ev]
            if rooted and event_obs(e) and all(cred_obs(n) for n in sessions) and all(
                    caller_kept(i) and (creds[ev[i]["uses"]]["kind"] == "user" or key_ok(i, "access_key"))
                    for i in issuances):
                cov["chain_observable_of"] += 1
                cov["chain_observable_correct"] += chain_ok
        out[s] = {"grouping_main": pairs({e: member.get(e) for e in items}, true),
                  "grouping_baseline": pairs({e: base.get(e) for e in items}, true),
                  "origin": origin, "parent": parent, "coverage": dict(cov)}
    pooled = {"grouping_main": pairs(all_main, all_true), "grouping_baseline": pairs(all_base, all_true)}
    for k in ("origin", "parent", "coverage"):
        total = Counter()
        for v in out.values():
            total.update(v[k])
        pooled[k] = dict(total)
    return out, pooled


def compare_metrics(cid, mine, pooled, reported, rep):
    diffs = []

    def cmp(where, ours, theirs, mapping):
        for k_ours, k_theirs in mapping.items():
            if ours.get(k_ours, 0) != theirs.get(k_theirs):
                diffs.append(f"{where} {k_theirs}: recomputed {ours.get(k_ours, 0)}, reported {theirs.get(k_theirs)}")

    same = lambda keys: {k: k for k in keys}
    pair_keys = same(["items", "grouped_items", "true_pairs", "predicted_pairs", "correct_pairs", "false_merge_pairs",
                      "false_split_pairs"])
    origin_keys = same(["true_edges", "eligible_edges", "lost_no_retained_activity", "lost_issuance_record",
                        "predicted", "tp", "fp", "fn"])
    parent_keys = same(["true_edges", "eligible_edges", "predicted", "tp", "fp", "fn"])
    for scope, ours, theirs in [("pooled", pooled, reported["pooled"])] + [
            (s, mine[s], reported["scenarios"].get(s, {})) for s in mine]:
        if not theirs:
            diffs.append(f"{scope} missing from metrics.json")
            continue
        cmp(f"{scope} grouping main", ours["grouping_main"], theirs["grouping"]["main"], pair_keys)
        cmp(f"{scope} grouping baseline", ours["grouping_baseline"], theirs["grouping"]["baseline"], pair_keys)
        cmp(f"{scope} origin", ours["origin"], theirs["origin_edges"], origin_keys)
        cmp(f"{scope} parent", ours["parent"], theirs["parent_edges"], parent_keys)
        c = theirs["coverage"]
        for ours_key, name in (("visible", "visible_activity"), ("observable", "observable_recovery"),
                               ("chain_visible", "full_chain_visible"), ("chain_observable", "full_chain_observable")):
            got = (ours["coverage"].get(f"{ours_key}_correct", 0), ours["coverage"].get(f"{ours_key}_of", 0))
            if got != (c[name]["correct"], c[name]["of"]):
                diffs.append(f"{scope} {name}: recomputed {got}, reported {(c[name]['correct'], c[name]['of'])}")
            expected_value = round(got[0] / got[1], 6) if got[1] else "not_applicable"
            if c[name]["value"] != expected_value:
                diffs.append(f"{scope} {name} value {c[name]['value']} should be {expected_value}")
    rep.check(f"{cid}: metrics recompute exactly", not diffs, "; ".join(diffs[:6]))


def relationships(a):
    views = {x["action_id"]: x["views"] for x in a["issuance_actions"]}
    return (sorted((g["account"], g["access_key"], tuple(g["members"]), g["origin"]["category"],
                    str(g["origin"]["reason"]), tuple(views.get(g["origin"].get("action_id"), ())),
                    tuple(g["origin"].get("candidates", []))) for g in a["groups"]),
            sorted((u["kind"], u["subject"], u["category"], u["reason"], tuple(u.get("candidates", [])))
                   for u in a["unresolved"]),
            sorted((x["action_id"], str(x["parent"].get("id")), str(x["parent"].get("reason"))) for x in a["issuance_actions"]),
            sorted(c["event_id"] for c in a["conflicts"]))


def logical(a, truth):
    T = Truth(truth, a)
    groups = sorted((str(T.scenario(g["members"])), str(T.cred(g["group_id"])),
                     tuple(sorted(T.event[e][1]["logical"] for e in g["members"] if e in T.event)),
                     g["origin"]["category"], str(g["origin"]["reason"]),
                     str(T.issuance(g["origin"]["action_id"])) if "action_id" in g["origin"] else "",
                     tuple(sorted(str(T.issuance(c)) for c in g["origin"].get("candidates", []))),
                     tuple(str(T.name(n)) for n in g["chain"]["nodes"])) for g in a["groups"])
    unresolved = sorted((u["kind"], str(T.event[u["subject"]][1]["logical"] if u["subject"] in T.event else
                                        T.name(u["subject"])), u["category"], u["reason"]) for u in a["unresolved"])
    return groups, unresolved


def check_expectations(cid, exp, a, truth, rep):
    T = Truth(truth, a)
    fails = []
    for s, e in exp.items():
        if s == "removed":
            continue
        groups = {}
        for gid, g in T.groups.items():
            if T.scenario(g["members"]) == s:
                groups[T.cred(gid) or f"mixed {gid}"] = g
        if "groups" in e:
            got = {k: sorted(T.event[m][1]["logical"] for m in g["members"]) for k, g in groups.items()}
            if got != {k: sorted(v) for k, v in e["groups"].items()}:
                fails.append(f"{s} groups {got}")
        for cred, want in e.get("origins", {}).items():
            o = groups.get(cred, {}).get("origin", {})
            if o.get("category") != want["category"]:
                fails.append(f"{s} origin {cred} category {o.get('category')}")
            if "reason" in want and o.get("reason") != want["reason"]:
                fails.append(f"{s} origin {cred} reason {o.get('reason')}")
            if "issuance" in want and (o.get("action_id") not in T.actions or T.issuance(o["action_id"]) != want["issuance"]):
                fails.append(f"{s} origin {cred} issuance")
            if "views" in want and len(T.actions.get(o.get("action_id"), {}).get("views", [])) != want["views"]:
                fails.append(f"{s} origin {cred} views")
            if "candidates" in want and sorted(str(T.issuance(c)) for c in o.get("candidates", [])) != sorted(want["candidates"]):
                fails.append(f"{s} origin {cred} candidates")
        for lid, want in e.get("ungrouped", {}).items():
            eids = [eid for eid, (sc, r) in T.event.items() if sc == s and r["logical"] == lid]
            u = next((u for u in a["unresolved"] if u["subject"] in eids and u["kind"] == "event_credential"), {})
            if u.get("category") != want["category"] or sorted(str(T.issuance(c)) for c in u.get("candidates", [])) \
                    != sorted(want["candidates"]):
                fails.append(f"{s} ungrouped {lid}")
        for iss, want in e.get("parents", {}).items():
            act = next((x for x in T.actions.values() if T.scenario(x["views"]) == s and T.issuance(x["action_id"]) == iss), None)
            p = (act or {}).get("parent", {})
            if p.get("kind") in ("principal", "group"):
                got = {"principal" if p["kind"] == "principal" else "credential": T.name(p["id"])}
            else:
                got = {"category": p.get("category"), "reason": p.get("reason")}
                if "candidates" in p:
                    got["candidates"] = sorted(str(T.name(c)) for c in p["candidates"])
            if got != want:
                fails.append(f"{s} parent {iss} {got}")
        if "principals" in e:
            got = {}
            for pid, node in T.principals.items():
                if T.scenario(node["events"]) == s:
                    entry = got.setdefault(T.name(pid) or f"unknown:{pid}", {"nodes": 0, "arns": 0})
                    entry["nodes"] += 1
                    entry["arns"] += len(node["arns"])
            if got != e["principals"]:
                fails.append(f"{s} principals {got}")
        for cred, want in e.get("chains", {}).items():
            ch = groups.get(cred, {}).get("chain", {})
            if ch.get("status") != want["status"] or ch.get("hops") != want["hops"] or (
                    "nodes" in want and [T.name(n) for n in ch.get("nodes", [])] != want["nodes"]):
                fails.append(f"{s} chain {cred}")
        if "failed_issuance" in e:
            got = sorted(T.event[o["event_id"]][1]["logical"] for o in a["issuance_records"]
                         if o["status"] == "failed_request" and T.event.get(o["event_id"], ("",))[0] == s)
            if got != sorted(e["failed_issuance"]):
                fails.append(f"{s} failed issuance {got}")
        if "conflicted_events" in e:
            got = sorted(T.event[c["event_id"]][1]["logical"] for c in a["conflicts"] if T.event.get(c["event_id"], ("",))[0] == s)
            if got != sorted(e["conflicted_events"]):
                fails.append(f"{s} conflicted {got}")
    rep.check(f"{cid}: hand-written expectations hold", not fails, "; ".join(fails[:6]))


def check_robustness(root, case, rep):
    d = root / "robustness" / case
    exp, run = load(d / "expected.json"), load(d / "run.json")
    path = d / "analysis" / "analysis.json"
    a = load(path) if path.is_file() else None
    fails = []
    if run["exit_code"] != exp["exit"]:
        fails.append(f"exit {run['exit_code']}")
    if a is None:
        fails.append("no analysis")
    else:
        if a["completeness"]["state"] != exp["state"]:
            fails.append(f"state {a['completeness']['state']}")
        errors = {i["alias"]: i["error"]["code"] for i in a["inputs"] if "error" in i}
        if "input_errors" in exp and errors != exp["input_errors"]:
            fails.append(f"input errors {errors}")
        for k in ("rejected_by_code", "out_of_scope_by_code"):
            if k in exp and a["counts"][k] != exp[k]:
                fails.append(f"{k} {a['counts'][k]}")
        for k, v in exp.get("counts", {}).items():
            if a["counts"].get(k) != v:
                fails.append(f"count {k}")
        inputs = Inputs(d / "inputs")
        for occ in (o for e in a["events"] for o in e["occurrences"]):
            if inputs.record(occ) is None:
                fails.append(f"occurrence {occ} not found in retained inputs")
                break
    rep.check(f"robustness {case}: outcome matches expected.json", not fails, "; ".join(fails[:5]))


def run_checks(root, contract_path, rep):
    if check_tree(root, rep) is None:
        return rep
    run = load(root / "run.json")
    got = check_contract(root, run, contract_path, rep)
    if got is None:
        return rep
    contract, suite = got
    expectations = load(root / "suite" / Path(suite["expectations"]).name)
    metrics = load(root / "metrics.json")
    analyses, truths = {}, {}
    for cid in contract["conditions"]:
        d = root / "conditions" / cid
        try:
            a, truth, manifest = load(d / "analysis" / "analysis.json"), load(d / "truth" / "truth.json"), \
                load(d / "truth" / "manifest.json")
            reported = load(d / "metrics.json")
        except (OSError, ValueError) as exc:
            rep.check(f"{cid}: readable", False, str(exc))
            continue
        analyses[cid], truths[cid] = a, truth
        inputs = Inputs(d / "inputs")
        listed = {v["sha256"] for v in manifest["files"].values()}
        rep.check(f"{cid}: inputs match the perturbation manifest", listed == set(inputs.by_hash),
                  "input files differ from the manifest")
        used = {i["sha256"] for i in a["inputs"] if i["status"] == "ok"}
        rep.check(f"{cid}: analysed inputs are retained", used <= set(inputs.by_hash), "an analysed input is missing")
        check_evidence_links(cid, a, inputs, rep)
        mine, pooled = recompute(a, truth, manifest)
        compare_metrics(cid, mine, pooled, reported, rep)
        summary = metrics["conditions"].get(cid, {}).get("pooled")
        rep.check(f"{cid}: run summary matches condition metrics", summary == reported["pooled"],
                  "metrics.json summary differs from the condition's metrics")
        if cid in expectations:
            check_expectations(cid, expectations[cid], a, truth, rep)
    if "complete" in analyses:
        ref = relationships(analyses["complete"])
        lref = logical(analyses["complete"], truths["complete"])
        inv = expectations["invariance"]
        for cid, a in analyses.items():
            kind = cid.rsplit("-s", 1)[0]
            if kind in inv["same_relationships_as_complete"]:
                rep.check(f"{cid}: same relationships as complete", relationships(a) == ref, "relationships differ")
            if kind in inv["same_logical_results_as_complete"]:
                rep.check(f"{cid}: same logical results as complete", logical(a, truths[cid]) == lref,
                          "logical results differ")
        prec = expectations["precision"]["complete"]
        _, pooled = recompute(analyses["complete"], truths["complete"],
                              load(root / "conditions" / "complete" / "truth" / "manifest.json"))
        rep.check("complete: no incorrect exact links or merges",
                  pooled["origin"]["fp"] == prec["origin_false_positives"]
                  and pooled["parent"]["fp"] == prec["parent_false_positives"]
                  and pooled["grouping_main"]["false_merge_pairs"] == prec["grouping_false_merge_pairs"],
                  f"origin fp {pooled['origin']['fp']}, parent fp {pooled['parent']['fp']}, "
                  f"merges {pooled['grouping_main']['false_merge_pairs']}")
    for case in contract["robustness_cases"]:
        if (root / "robustness" / case).is_dir():
            check_robustness(root, case, rep)
    claimed = load(root / "assertions.json")
    rep.check("assertions.json totals are consistent", claimed["failed"] == sum(not i["passed"] for i in claimed["items"])
              and claimed["total"] == len(claimed["items"]), "assertion totals do not add up")
    rep.check("run.json claim agrees with the checker",
              run["all_assertions_passed"] == (not rep.failed and claimed["failed"] == 0),
              f"run.json says {run['all_assertions_passed']}")
    return rep


def write_new(path, text):
    path = Path(os.path.abspath(path))
    if path.exists():
        raise FileExistsError(f"{path} already exists")
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.link(tmp, path)
    finally:
        os.unlink(tmp)


def check_cli(args):
    root = Path(os.path.abspath(args.evidence))
    out = Path(os.path.abspath(args.output))
    if not root.is_dir():
        sys.stderr.write(f"error: {root} is not a directory\n")
        return 2
    if out.exists() or not out.parent.is_dir():
        sys.stderr.write(f"error: {out} already exists or its folder is missing\n")
        return 2
    rep = Report()
    try:
        run_checks(root, args.contract, rep)
    except (OSError, ValueError, KeyError, TypeError, StopIteration, AttributeError) as exc:
        rep.check("evidence readable", False, f"{type(exc).__name__}: {exc}")
    result = {"evidence": root.name, "checks": len(rep.items), "failed": len(rep.failed), "items": rep.items}
    try:
        write_new(out, json.dumps(result, indent=1) + "\n")
    except OSError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    sys.stdout.write(f"{len(rep.items) - len(rep.failed)} of {len(rep.items)} checks passed -> {out}\n")
    for item in rep.failed[:10]:
        sys.stdout.write(f"FAILED {item['check']}: {item['reason']}\n")
    return 1 if rep.failed else 0
