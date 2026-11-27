from collections import Counter
from math import comb

METRICS_VERSION = "metrics-v2"


def ratio(n, d):
    return round(n / d, 6) if d else "not_applicable"


def pair_counts(pred, true):
    joint, a, b = Counter(), Counter(), Counter()
    for item, label in true.items():
        b[label] += 1
        p = pred.get(item)
        if p is not None:
            a[p] += 1
            joint[(p, label)] += 1
    tp = sum(comb(v, 2) for v in joint.values())
    pp = sum(comb(v, 2) for v in a.values())
    tt = sum(comb(v, 2) for v in b.values())
    grouped = sum(a.values())
    return {"items": len(true), "grouped_items": grouped, "coverage": ratio(grouped, len(true)),
            "true_pairs": tt, "predicted_pairs": pp, "correct_pairs": tp, "false_merge_pairs": pp - tp,
            "false_split_pairs": tt - tp, "precision": ratio(tp, pp), "recall": ratio(tp, tt)}


def label_only_baseline(analysis):
    out = {}
    for e in analysis["events"]:
        f = e["fields"]
        if f.get("identity_type") == "AssumedRole":
            out[e["event_id"]] = (f["account"], f["arn"]) if f.get("account") and f.get("arn") else None
    return out


class Mapper:
    def __init__(self, analysis, truth):
        self.truth = truth
        self.by_event = {}
        self.user_by_id = {}
        for s, t in truth["scenarios"].items():
            for eid, r in t["records"].items():
                self.by_event[eid] = (s, r["logical"])
            for uid, u in t["users"].items():
                self.user_by_id[(u["account"], u["principal_id"])] = (s, uid)
        self.groups = {g["group_id"]: g for g in analysis["groups"]}
        self.actions = {a["action_id"]: a for a in analysis["issuance_actions"]}
        self.principals = {p["principal_id"]: p for p in analysis["principals"]}
        self.member_group = {e: gid for gid, g in self.groups.items() for e in g["members"]}
        self.group_cred = {gid: self._cred_of(g["members"]) for gid, g in self.groups.items()}
        self.action_iss = {aid: self._single(self.by_event.get(v) for v in a["views"])
                           for aid, a in self.actions.items()}

    def uses(self, eid):
        s, lid = self.by_event[eid]
        return s, self.truth["scenarios"][s]["records"][eid]["uses"]

    @staticmethod
    def _single(values):
        vals = set(values)
        return vals.pop() if len(vals) == 1 and None not in vals else "mixed"

    def _cred_of(self, members):
        return self._single(self.uses(e) if e in self.by_event else None for e in members)

    def node(self, node_id):
        if node_id in self.groups:
            return ("cred", self.group_cred[node_id])
        if node_id in self.actions:
            return ("issuance", self.action_iss[node_id])
        if node_id in self.principals:
            p = self.principals[node_id]
            return ("user", self.user_by_id.get((p["account"], p["recorded_principal_id"]), "unknown"))
        return ("unknown", node_id)

    def scenario_of(self, node_id):
        if node_id in self.groups:
            ids = self.groups[node_id]["members"]
        elif node_id in self.actions:
            ids = self.actions[node_id]["views"]
        else:
            kind, value = self.node(node_id)
            return value[0] if isinstance(value, tuple) else None
        return next((self.by_event[e][0] for e in ids if e in self.by_event), None)


def logical_view(analysis, truth):
    """Everything the analysis says, renamed to ledger ids, per scenario."""
    m = Mapper(analysis, truth)
    out = {s: {"groups": {}, "ungrouped": {}, "origins": {}, "parents": {}, "chains": {}, "failed_issuance": [],
               "conflicted_events": [], "principals": {}} for s in truth["scenarios"]}

    def name(node_id):
        kind, value = m.node(node_id)
        if isinstance(value, tuple):
            return value[1]
        return f"{kind}:{value}"

    for gid, g in m.groups.items():
        cred = m.group_cred[gid]
        s = cred[0] if isinstance(cred, tuple) else m.by_event.get(g["members"][0], ("?",))[0]
        key = cred[1] if isinstance(cred, tuple) else f"mixed:{gid}"
        view = out.setdefault(s, {"groups": {}, "ungrouped": {}, "origins": {}, "parents": {}, "chains": {},
                                  "failed_issuance": [], "conflicted_events": [], "principals": {}})
        view["groups"][key] = sorted(m.by_event[e][1] for e in g["members"] if e in m.by_event)
        o = g["origin"]
        entry = {"category": o["category"], "reason": o["reason"]}
        if "action_id" in o:
            entry["issuance"] = name(o["action_id"])
            entry["views"] = len(m.actions[o["action_id"]]["views"])
        if "candidates" in o:
            entry["candidates"] = sorted(name(c) for c in o["candidates"])
        view["origins"][key] = entry
        view["chains"][key] = {"status": g["chain"]["status"], "hops": g["chain"]["hops"],
                               "nodes": [name(n) for n in g["chain"]["nodes"]]}
    for aid, a in m.actions.items():
        iss = m.action_iss[aid]
        if not isinstance(iss, tuple):
            continue
        parent = a.get("parent", {})
        if parent.get("kind") == "principal":
            out[iss[0]]["parents"][iss[1]] = {"principal": name(parent["id"])}
        elif parent.get("kind") == "group":
            out[iss[0]]["parents"][iss[1]] = {"credential": name(parent["id"])}
        else:
            out[iss[0]]["parents"][iss[1]] = {"category": parent.get("category"), "reason": parent.get("reason")}
            if "candidates" in parent:
                out[iss[0]]["parents"][iss[1]]["candidates"] = sorted(name(c) for c in parent["candidates"])
    for pid, p in m.principals.items():
        _, value = m.node(pid)
        s = next((m.by_event[e][0] for e in p["events"] if e in m.by_event), None)
        key = value[1] if isinstance(value, tuple) else f"unknown:{pid}"
        if s in out:
            entry = out[s]["principals"].setdefault(key, {"nodes": 0, "arns": 0})
            entry["nodes"] += 1
            entry["arns"] += len(p["arns"])
    for u in analysis["unresolved"]:
        if u["kind"] == "event_credential" and u["subject"] in m.by_event:
            s, lid = m.by_event[u["subject"]]
            out[s]["ungrouped"][lid] = {"category": u["category"], "reason": u["reason"],
                                        "candidates": sorted(name(c) for c in u.get("candidates", []))}
    for o in analysis["issuance_records"]:
        if o["status"] == "failed_request" and o["event_id"] in m.by_event:
            s, lid = m.by_event[o["event_id"]]
            out[s]["failed_issuance"].append(lid)
    for c in analysis["conflicts"]:
        if c["event_id"] in m.by_event:
            s, lid = m.by_event[c["event_id"]]
            out[s]["conflicted_events"].append(lid)
    for view in out.values():
        view["failed_issuance"].sort()
        view["conflicted_events"].sort()
    return out


def _true_chain(t, cred):
    nodes, cur, seen = [cred], cred, set()
    while cur not in seen:
        seen.add(cur)
        c = t["credentials"][cur]
        issuer = c.get("issued_by")
        if issuer is None:
            return nodes, False
        nodes.insert(0, issuer)
        caller = t["events"][issuer]["uses"]
        cc = t["credentials"][caller]
        if cc["kind"] == "user":
            nodes.insert(0, cc["user"])
            return nodes, True
        nodes.insert(0, caller)
        cur = caller
    return nodes, False


def score(analysis, truth, manifest):
    m = Mapper(analysis, truth)
    removed = {r["event_id"] for r in manifest.get("removed", [])}
    changed = {(c["event_id"], c["field"]) for c in manifest.get("field_changes", [])}
    lv = logical_view(analysis, truth)
    baseline = label_only_baseline(analysis)
    scenarios, all_main, all_base, all_true = {}, {}, {}, {}

    for s, t in sorted(truth["scenarios"].items()):
        ev = t["events"]
        creds = t["credentials"]
        items = sorted(e for e, r in t["records"].items() if r["identity_type"] == "AssumedRole" and e not in removed)
        true = {e: (s, t["records"][e]["uses"]) for e in items}
        main = {e: m.member_group.get(e) for e in items}
        base = {e: baseline.get(e) for e in items}
        all_true.update(true)
        all_main.update(main)
        all_base.update(base)

        def retained(lid):
            return ev[lid]["logged"] and any(e not in removed for e in ev[lid]["event_ids"])

        def caller_view_retained(lid):
            return any(e not in removed and t["records"][e]["view"] != "owner" for e in ev[lid]["event_ids"])

        def issued_key_ok(lid):
            info = ev[lid]
            return (info["outcome"] == "success" and retained(lid) and "issued_key" not in info["declared"]
                    and not any((e, "issued_key") in changed for e in info["event_ids"]))

        def caller_key_ok(lid):
            info = ev[lid]
            if creds[info["uses"]]["kind"] == "user":
                return True
            return "access_key" not in info["declared"] and not any(
                (e, "access_key") in changed for e in info["event_ids"])

        def cred_observable(cid):
            c = creds[cid]
            return (c["kind"] == "session" and c["issued_by"] is not None and not c["contradicted"]
                    and issued_key_ok(c["issued_by"]) and not ev[c["issued_by"]]["conflict_copy"])

        def event_observable(eid):
            info = ev[t["records"][eid]["logical"]]
            return ("access_key" not in info["declared"] and (eid, "access_key") not in changed
                    and not info["conflict_copy"])

        retained_creds = {t["records"][e]["uses"] for e in items}
        true_edges = {cid: c["issued_by"] for cid, c in creds.items() if c["kind"] == "session" and c["issued_by"]}
        eligible, lost_activity, lost_issuance = {}, 0, 0
        for cid, iss in true_edges.items():
            if cid not in retained_creds:
                lost_activity += 1
            elif not retained(iss):
                lost_issuance += 1
            else:
                eligible[cid] = iss
        predicted = []
        for link in analysis["links"]:
            if link["kind"] == "origin" and m.scenario_of(link["to"]) == s:
                predicted.append((m.group_cred[link["to"]], m.action_iss[link["from"]]))
        hit = {c[1] for c, i in predicted if isinstance(c, tuple) and isinstance(i, tuple)
               and true_edges.get(c[1]) == i[1]}
        tp = sum(1 for c, i in predicted if isinstance(c, tuple) and isinstance(i, tuple)
                 and true_edges.get(c[1]) == i[1])
        origin = {"true_edges": len(true_edges), "eligible_edges": len(eligible),
                  "lost_no_retained_activity": lost_activity, "lost_issuance_record": lost_issuance,
                  "predicted": len(predicted), "tp": tp, "fp": len(predicted) - tp, "fn": len(eligible) - len(hit),
                  "precision": ratio(tp, len(predicted)), "recall": ratio(len(hit), len(eligible))}

        true_parents = {}
        for lid, info in ev.items():
            if info["kind"] == "assume_role" and info["outcome"] == "success" and info["logged"]:
                c = creds[info["uses"]]
                true_parents[lid] = ("user", c["user"]) if c["kind"] == "user" else ("cred", info["uses"])
        p_eligible = {lid for lid in true_parents if retained(lid) and caller_view_retained(lid)}
        p_pred, p_hit = [], set()
        for link in analysis["links"]:
            if link["kind"] != "parent":
                continue
            if m.scenario_of(link["to"]) != s:
                continue
            iss = m.action_iss[link["to"]]
            kind, value = m.node(link["from"])
            got = (kind, value[1]) if isinstance(value, tuple) else (kind, value)
            ok = isinstance(iss, tuple) and true_parents.get(iss[1]) == got
            p_pred.append(ok)
            if ok:
                p_hit.add(iss[1])
        p_retained = {lid for lid in true_parents if retained(lid)}
        parent = {"true_edges": len(true_parents), "eligible_edges": len(p_eligible),
                  "lost_issuance_record": len(true_parents) - len(p_retained),
                  "lost_caller_view": len(p_retained) - len(p_eligible), "predicted": len(p_pred),
                  "tp": sum(p_pred), "fp": len(p_pred) - sum(p_pred), "fn": len(p_eligible) - len(p_hit),
                  "precision": ratio(sum(p_pred), len(p_pred)), "recall": ratio(len(p_hit), len(p_eligible))}

        vis_d = vis_n = obs_d = obs_n = chain_vis_d = chain_vis_n = chain_obs_d = chain_obs_n = 0
        for e in items:
            cid = t["records"][e]["uses"]
            c = creds[cid]
            if not c.get("issued_by"):
                continue
            gid = m.member_group.get(e)
            o = m.groups[gid]["origin"] if gid else None
            correct = bool(o and o["category"] == "EXACT_KEY_JOIN" and m.group_cred[gid] == (s, cid)
                           and m.action_iss[o["action_id"]] == (s, c["issued_by"]))
            vis_d += 1
            vis_n += correct
            if event_observable(e) and cred_observable(cid):
                obs_d += 1
                obs_n += correct
            nodes, rooted = _true_chain(t, cid)
            chain = lv[s]["chains"].get(cid) if gid and m.group_cred[gid] == (s, cid) else None
            chain_ok = bool(rooted and chain and chain["status"] == "complete" and chain["nodes"] == nodes)
            chain_vis_d += 1
            chain_vis_n += chain_ok
            chain_creds = [n for n in nodes if n in creds and creds[n]["kind"] == "session"]
            chain_iss = [n for n in nodes if n in ev]
            if rooted and event_observable(e) and all(cred_observable(n) for n in chain_creds) \
                    and all(caller_key_ok(i) and caller_view_retained(i) for i in chain_iss):
                chain_obs_d += 1
                chain_obs_n += chain_ok

        lost = [r for r in manifest.get("removed", []) if r["scenario"] == s]
        scenarios[s] = {
            "grouping": {"main": pair_counts(main, true), "baseline": pair_counts(base, true)},
            "origin_edges": origin,
            "parent_edges": parent,
            "coverage": {
                "visible_activity": {"correct": vis_n, "of": vis_d, "value": ratio(vis_n, vis_d)},
                "observable_recovery": {"correct": obs_n, "of": obs_d, "value": ratio(obs_n, obs_d)},
                "full_chain_visible": {"correct": chain_vis_n, "of": chain_vis_d, "value": ratio(chain_vis_n, chain_vis_d)},
                "full_chain_observable": {"correct": chain_obs_n, "of": chain_obs_d,
                                          "value": ratio(chain_obs_n, chain_obs_d)},
            },
            "removed": {"events": len(lost), "issuance": sum(1 for r in lost if r["kind"] == "issuance"),
                        "activity": sum(1 for r in lost if r["kind"] == "activity"),
                        "assumed_role_events": sum(1 for r in lost if r["identity_type"] == "AssumedRole"),
                        "of_events": len({e for info in ev.values() for e in info["event_ids"]})},
        }
    return {"metrics_version": METRICS_VERSION, "scenarios": scenarios,
            "pooled": _pool(scenarios, all_main, all_base, all_true)}


def _pool(scenarios, main, base, true):
    def add(path):
        total = {}
        for s in scenarios.values():
            node = s
            for p in path:
                node = node[p]
            for k, v in node.items():
                if isinstance(v, int) and not isinstance(v, bool):
                    total[k] = total.get(k, 0) + v
        return total

    origin, parent = add(["origin_edges"]), add(["parent_edges"])
    for block in (origin, parent):
        block["precision"] = ratio(block["tp"], block["predicted"])
        block["recall"] = ratio(block["eligible_edges"] - block["fn"], block["eligible_edges"])
    coverage = {}
    for name in ("visible_activity", "observable_recovery", "full_chain_visible", "full_chain_observable"):
        c = add(["coverage", name])
        coverage[name] = {"correct": c["correct"], "of": c["of"], "value": ratio(c["correct"], c["of"])}
    return {"grouping": {"main": pair_counts(main, true), "baseline": pair_counts(base, true)},
            "origin_edges": origin, "parent_edges": parent, "coverage": coverage, "removed": add(["removed"]),
            "weighting": "pooled values are summed counts across scenarios, not averages of per-scenario rates"}
