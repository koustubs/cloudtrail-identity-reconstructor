from hashlib import sha256

from .model import POINTERS, parse_arn

RULES = {
    "R1": "R1/v1: AssumedRole activity sharing a recorded (accountId, accessKeyId) is one credential group",
    "R2": "R2/v2: a successful sts AssumeRole action whose recorded issued key and target account equal a group tuple, "
          "with no contradicting role, session, principal, source identity, expiration or time assertion, is its origin",
    "R3": "R3/v2: the caller fields of an issuance are its parent, kept apart from the issued key. An IAMUser parent is "
          "the recorded (accountId, principalId); ARNs are kept as observed names, and an ARN without a principalId "
          "only gives candidates",
    "R4": "R4/v1: a group without an observed origin is kept and its origin is unresolved",
    "R5": "R5/v1: context fields only narrow candidate sets and never make a join",
    "R6": "R6/v2: distinct eventIDs stay distinct events; sharedEventID ties views of one issuance, and those views must "
          "agree on every request and response value they both carry",
}
OTHER_ISSUING = {"AssumeRoleWithSAML", "AssumeRoleWithWebIdentity", "GetSessionToken", "GetFederationToken", "AssumeRoot"}
GROUP_ASSERTIONS = ("arn", "principal_id", "issuer_arn", "issuer_account", "issuer_principal_id",
                    "creation_date_utc", "session_source_identity")
CORROBORATION = (("assumed_role_arn", "arn"), ("role_arn", "issuer_arn"), ("assumed_role_id", "principal_id"),
                 ("request_source_identity", "session_source_identity"))
ACTION_FIELDS = ("role_arn", "role_session_name", "request_source_identity", "issued_key", "expiration",
                 "assumed_role_arn", "assumed_role_id", "event_time", "error_code")
MAX_LISTED = 20


def make_id(prefix, *parts):
    return prefix + "-" + sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:16]


def cite(ev, field):
    return {"event_id": ev["event_id"], "occurrence": ev["occurrences"][0], "pointer": POINTERS[field],
            "value": ev["f"][field]}


def _when(ev):
    return {"event_id": ev["event_id"], "event_time": ev["event_time"]}


def _assertion(ev, name):
    """What one view says about an action field, comparable across views. None means it says nothing."""
    f = ev["f"]
    if name == "event_time":
        return ("t", ev["ns"]["event"])
    if name == "error_code":
        return ("v", f["error_code"] or "")
    if name == "expiration":
        if f["expiration"] is None:
            return None
        return ("t", ev["ns"]["expiration"]) if ev["ns"]["expiration"] is not None else ("v", f["expiration"])
    return None if f[name] is None else ("v", f[name])


def _shown(ev, name):
    if name == "event_time":
        return ev["event_time_raw"]
    return ev["f"][name]


def merge_views(evs):
    """Reconcile the views of one action. A value missing from a view never conflicts; two different values do."""
    merged, disagreements, source = {}, [], {}
    for name in ACTION_FIELDS:
        seen = {}
        for ev in evs:
            v = _assertion(ev, name)
            if v is not None:
                seen.setdefault(v, []).append(ev)
        if len(seen) > 1:
            disagreements.append({"field": name, "values": [
                {"value": _shown(group[0], name), "events": [e["event_id"] for e in group]}
                for _, group in sorted(seen.items())]})
        holders = [ev for ev in evs if _assertion(ev, name) is not None]
        source[name] = holders[0] if holders else None
    for name in POINTERS:
        holder = next((ev for ev in evs if ev["f"][name] is not None), None)
        merged[name] = holder["f"][name] if holder else None
    first = evs[0]
    merged["time"], merged["time_ns"] = first["event_time"], first["ns"]["event"]
    exp = source["expiration"]
    merged["expiration_ns"] = exp["ns"]["expiration"] if exp else None
    return merged, disagreements, source


def _target_accounts(f):
    req, resp = parse_arn(f["role_arn"]), parse_arn(f["assumed_role_arn"])
    return req if req and req["kind"] == "iam_role" else None, resp if resp and resp["kind"] == "assumed_role" else None


def _account_of(f):
    req, resp = _target_accounts(f)
    return (resp or req or {}).get("account")


def _classify(f, views):
    req, resp = _target_accounts(f)
    problems = []
    if req and resp:
        if req["account"] != resp["account"]:
            problems.append("role_arn account differs from assumedRoleUser arn account")
        if req["role_name"] != resp["role_name"]:
            problems.append("role_arn role name differs from assumedRoleUser arn role name")
    if resp and f["role_session_name"] and resp["session_name"] != f["role_session_name"]:
        problems.append("roleSessionName differs from assumedRoleUser arn session")
    accounts = {x["account"] for x in (req, resp) if x}
    if f["error_code"]:
        status = "failed_request"
    elif not f["issued_key"]:
        status = "issued_key_missing"
    elif problems:
        status = "context_conflict"
    elif len(accounts) != 1:
        status = "target_account_missing"
    else:
        status = "issued"
    return {
        "views": views,
        "status": status,
        "target_account": accounts.pop() if len(accounts) == 1 else None,
        "issued_key": f["issued_key"],
        "role_arn": f["role_arn"] if req else None,
        "role_name": (req or resp or {}).get("role_name"),
        "session_name": resp["session_name"] if resp else f["role_session_name"],
        "time": f["time"],
        "shared_event_id": f["shared_event_id"],
        "problems": problems,
        "notes": ["response_fields_on_failed_request"] if status == "failed_request" and f["issued_key"] else [],
    }


class Reconstruction:
    def __init__(self, events, conflicts, limits):
        self.events = events
        self.conflicts = conflicts
        self.limits = limits
        self.groups = {}
        self.ungrouped = []
        self.observations = []
        self.actions = {}
        self.links = []
        self.unresolved = []
        self.chains = []
        self.notes = []
        self.origin = {}
        self.parent = {}

    def run(self):
        self._group()
        self._issuances()
        self._origins()
        self._parents()
        self._chains()
        self._unresolved_events()
        return self

    def _group(self):
        key_accounts = {}
        for eid in sorted(self.events):
            ev = self.events[eid]
            f = ev["f"]
            if f["identity_type"] != "AssumedRole":
                continue
            if f["account"] and f["access_key"]:
                t = (f["account"], f["access_key"])
                g = self.groups.get(t)
                if g is None:
                    g = self.groups[t] = {"group_id": make_id("g", *t), "account": t[0], "access_key": t[1],
                                          "members": []}
                g["members"].append(eid)
                key_accounts.setdefault(t[1], set()).add(t[0])
                self.links.append({"kind": "membership", "rule": "R1", "category": "EXACT_KEY_JOIN",
                                   "from": eid, "to": g["group_id"],
                                   "evidence": [cite(ev, "identity_type"), cite(ev, "account"), cite(ev, "access_key")]})
            else:
                self.ungrouped.append(eid)
        for t, g in self.groups.items():
            members = [self.events[e] for e in g["members"]]
            values = {name: {} for name in GROUP_ASSERTIONS}
            for ev in members:
                for name in GROUP_ASSERTIONS:
                    v = ev["f"].get(name)
                    if v is not None:
                        values[name].setdefault(v, []).append(ev["event_id"])
            g["assertions"] = {n: sorted(vals) for n, vals in values.items() if vals}
            issues = [{"field": n, "values": [{"value": v, "events": e[:5]} for v, e in sorted(vals.items())]}
                      for n, vals in values.items() if len(vals) > 1]
            for ev in members:
                issues.extend(self._member_checks(ev, g))
            g["inconsistencies"] = issues[:MAX_LISTED]
            g["regions"] = sorted({ev["f"]["region"] for ev in members if ev["f"]["region"]})
            times = sorted((ev["ns"]["event"], ev["event_time"]) for ev in members)
            g["first_seen"], g["last_seen"] = times[0][1], times[-1][1]
        for key, accounts in sorted(key_accounts.items()):
            if len(accounts) > 1:
                self.notes.append({"code": "key_seen_in_multiple_accounts",
                                   "groups": sorted(self.groups[(a, key)]["group_id"] for a in accounts)})

    def _member_checks(self, ev, g):
        f = ev["f"]
        out = []
        arn, issuer = parse_arn(f["arn"]), parse_arn(f["issuer_arn"])
        if arn and arn["kind"] == "assumed_role":
            if arn["account"] != g["account"]:
                out.append({"field": "arn_account", "event": ev["event_id"], "detail": cite(ev, "arn")})
            if issuer and issuer["kind"] == "iam_role" and issuer["role_name"] != arn["role_name"]:
                out.append({"field": "issuer_role_vs_arn_role", "event": ev["event_id"],
                            "detail": [cite(ev, "issuer_arn"), cite(ev, "arn")]})
            pid = f["principal_id"]
            if pid and ":" in pid and pid.split(":", 1)[1] != arn["session_name"]:
                out.append({"field": "principal_session_vs_arn_session", "event": ev["event_id"],
                            "detail": [cite(ev, "principal_id"), cite(ev, "arn")]})
        if f["issuer_account"] and f["issuer_account"] != g["account"]:
            out.append({"field": "issuer_account", "event": ev["event_id"], "detail": cite(ev, "issuer_account")})
        return out

    def _make_action(self, obs, merged, source):
        views = obs["views"]
        act = {"action_id": make_id("i", *views), "views": views, "status": obs["status"],
               "target_account": obs["target_account"], "issued_key": obs["issued_key"], "role_arn": obs["role_arn"],
               "role_name": obs["role_name"], "session_name": obs["session_name"], "time": obs["time"]}
        self.actions[act["action_id"]] = act
        self.merged[act["action_id"]] = (merged, source)
        return act

    def _issuances(self):
        self.by_tuple, self.competing, self.by_key, self.merged = {}, {}, {}, {}
        self.view_conflicts = []
        clusters = {}
        for eid in sorted(self.events):
            ev = self.events[eid]
            if ev["event_source"] != "sts.amazonaws.com":
                continue
            if ev["event_name"] == "AssumeRole":
                shared = ev["f"]["shared_event_id"]
                clusters.setdefault(("shared", shared) if shared else ("event", eid), []).append(ev)
            elif ev["event_name"] in OTHER_ISSUING and ev["f"]["issued_key"]:
                obs = {"event_id": eid, "views": [eid], "status": "issuance_api_outside_profile",
                       "api": ev["event_name"], "issued_key": ev["f"]["issued_key"], "time": ev["event_time"],
                       "problems": [], "notes": []}
                self.observations.append(obs)
                self.by_key.setdefault(obs["issued_key"], []).append(obs)
        issued, keyless = {}, []
        for _, evs in sorted(clusters.items()):
            views = [ev["event_id"] for ev in evs]
            merged, disagreements, source = merge_views(evs)
            if disagreements:
                claims = sorted({(_account_of(ev["f"]), ev["f"]["issued_key"]) for ev in evs if ev["f"]["issued_key"]},
                                key=str)
                obs = {"views": views, "status": "view_conflict", "issued_key": None,
                       "shared_event_id": evs[0]["f"]["shared_event_id"], "time": merged["time"],
                       "disagreements": disagreements[:MAX_LISTED], "claims": claims, "problems": [], "notes": []}
                self.view_conflicts.append(obs)
            else:
                obs = _classify(merged, views)
            for eid in views:
                self.observations.append({"event_id": eid, **obs})
            if obs["status"] == "issued":
                issued.setdefault((obs["target_account"], obs["issued_key"]), []).append((obs, merged, source))
            elif obs["status"] == "issued_key_missing":
                keyless.append((obs, merged, source))
            elif obs["status"] != "view_conflict" and obs["issued_key"]:
                self.by_key.setdefault(obs["issued_key"], []).append(obs)
        for t, found in sorted(issued.items()):
            if len(found) == 1:
                self.by_tuple[t] = self._make_action(*found[0])
            else:
                self.competing[t] = sorted(v for obs, _, _ in found for v in obs["views"])
        self.keyless = [self._make_action(*x) for x in keyless]
        self.conflict_claims = {}
        for eid, variants in self.conflicts.items():
            for v in variants:
                if v is None:
                    continue
                f = v["f"]
                if v["event_source"] == "sts.amazonaws.com" and v["event_name"] == "AssumeRole" and f["issued_key"]:
                    self.conflict_claims.setdefault(f["issued_key"], set()).add((_account_of(f), eid))

    def _corroborate(self, act, g):
        problems, compared, unavailable = [], set(), set()
        v, source = self.merged[act["action_id"]]
        for eid in g["members"]:
            ev = self.events[eid]
            m = ev["f"]
            for a, b in CORROBORATION:
                if v[a] is None or m[b] is None:
                    unavailable.add(f"{a}=={b}")
                    continue
                compared.add(f"{a}=={b}")
                if v[a] != m[b]:
                    problems.append({"check": f"{a}=={b}", "issuance": cite(source[a], a), "activity": cite(ev, b)})
            if ev["ns"]["event"] < v["time_ns"]:
                problems.append({"check": "activity_not_before_issuance", "issuance": _when(source["event_time"]),
                                 "activity": _when(ev)})
            if v["expiration_ns"] is not None and ev["ns"]["event"] > v["expiration_ns"]:
                problems.append({"check": "activity_not_after_expiration",
                                 "issuance": cite(source["expiration"], "expiration"), "activity": _when(ev)})
        (compared if v["expiration_ns"] is not None else unavailable).add("activity_within_expiration")
        if g["inconsistencies"]:
            problems.append({"check": "group_assertions_consistent", "detail": g["inconsistencies"][:3]})
        return problems, sorted(compared), sorted(unavailable - compared)

    def _candidates(self, actions, account, roles, sessions, latest):
        out = []
        for act in actions:
            if act["target_account"] and account and act["target_account"] != account:
                continue
            if act["role_arn"] and roles and act["role_arn"] not in roles:
                continue
            if act["session_name"] and sessions and act["session_name"] not in sessions:
                continue
            if latest is not None and self.merged[act["action_id"]][0]["time_ns"] > latest:
                continue
            out.append(act["action_id"])
        out.sort()
        limit = self.limits.candidates
        return out[:limit], len(out) > limit

    def _context(self, evs):
        roles = {e["f"]["issuer_arn"] for e in evs if e["f"]["issuer_arn"]}
        sessions = set()
        for e in evs:
            arn = parse_arn(e["f"]["arn"])
            if arn and arn["kind"] == "assumed_role":
                sessions.add(arn["session_name"])
        return roles, sessions, min(e["ns"]["event"] for e in evs)

    def _set_origin(self, g, category, reason, **extra):
        origin = {"category": category, "reason": reason, **extra}
        self.origin[g["group_id"]] = origin
        g["origin"] = origin
        if category != "EXACT_KEY_JOIN":
            self.unresolved.append({"subject": g["group_id"], "kind": "group_origin", "category": category,
                                    "reason": reason, **extra})

    def _origins(self):
        for t, g in sorted(self.groups.items(), key=lambda kv: kv[1]["group_id"]):
            account, key = t
            claims = [eid for acct, eid in self.conflict_claims.get(key, ()) if acct in (None, account)]
            others = [o for o in self.by_key.get(key, ()) if o.get("target_account") in (None, account)]
            status_of = {o["status"] for o in others}
            views_against = sorted(v for obs in self.view_conflicts
                                   if any(k == key and a in (None, account) for a, k in obs["claims"])
                                   for v in obs["views"])
            if claims:
                self._set_origin(g, "CONFLICTED", "record_conflict", events=sorted(claims))
            elif views_against:
                self._set_origin(g, "CONFLICTED", "view_conflict", events=views_against)
            elif t in self.competing:
                self._set_origin(g, "CONFLICTED", "competing_issuances", events=self.competing[t])
            elif t in self.by_tuple:
                act = self.by_tuple[t]
                problems, compared, unavailable = self._corroborate(act, g)
                if problems:
                    self._set_origin(g, "CONFLICTED", "context_conflict", action_id=act["action_id"],
                                     problems=problems[:MAX_LISTED], problems_total=len(problems))
                else:
                    view_evs = [self.events[v] for v in act["views"]]
                    rep = self.events[g["members"][0]]
                    evidence = []
                    for vev in view_evs:
                        evidence.extend(cite(vev, name) for name in ("issued_key", "assumed_role_arn", "role_arn")
                                        if vev["f"][name])
                    evidence += [cite(rep, "account"), cite(rep, "access_key")]
                    self._set_origin(g, "EXACT_KEY_JOIN", None, action_id=act["action_id"])
                    self.links.append({"kind": "origin", "rule": "R2", "category": "EXACT_KEY_JOIN",
                                       "from": act["action_id"], "to": g["group_id"], "evidence": evidence,
                                       "corroboration": {"compared": compared, "unavailable": unavailable}})
            elif "context_conflict" in status_of:
                self._set_origin(g, "CONFLICTED", "context_conflict",
                                 events=sorted(v for o in others if o["status"] == "context_conflict" for v in o["views"]))
            elif "failed_request" in status_of:
                self._set_origin(g, "UNRESOLVED", "failed_request",
                                 events=sorted(v for o in others if o["status"] == "failed_request" for v in o["views"]))
            elif "issuance_api_outside_profile" in status_of:
                self._set_origin(g, "UNRESOLVED", "issuance_api_outside_profile",
                                 events=sorted(v for o in others
                                               if o["status"] == "issuance_api_outside_profile" for v in o["views"]))
            elif "target_account_missing" in status_of:
                self._set_origin(g, "CANDIDATE_ONLY", "target_account_missing",
                                 events=sorted(v for o in others if o["status"] == "target_account_missing" for v in o["views"]))
            else:
                roles, sessions, first = self._context([self.events[e] for e in g["members"]])
                cands, truncated = self._candidates(self.keyless, account, roles, sessions, first)
                if cands:
                    self._set_origin(g, "CANDIDATE_ONLY", "issued_key_missing", candidates=cands,
                                     candidates_truncated=truncated)
                else:
                    self._set_origin(g, "UNRESOLVED", "no_observed_issuance")

    def _caller(self, ev):
        """(kind, id, evidence) for the caller of one issuance view."""
        f = ev["f"]
        kind = f["identity_type"]
        if kind == "AssumedRole":
            if f["account"] and f["access_key"]:
                g = self.groups[(f["account"], f["access_key"])]
                return ("group", g["group_id"], [cite(ev, "identity_type"), cite(ev, "account"), cite(ev, "access_key")])
            return ("unresolved", "activity_key_missing", None)
        if kind != "IAMUser":
            return ("unsupported", "unsupported_identity_type", None)
        if not f["account"]:
            return ("unresolved", "caller_identity_incomplete", None)
        names = [n for n in ("arn", "user_name") if f[n]]
        if f["arn"]:
            arn = parse_arn(f["arn"])
            if arn and arn["kind"] == "unsupported":
                return ("unresolved", "caller_identity_incomplete", None)
            if not arn or arn["kind"] != "iam_user" or arn["account"] != f["account"] or (
                    f["user_name"] and f["user_name"] != arn["user_name"]):
                return ("conflict", "caller_identity_conflict",
                        [cite(ev, "identity_type"), cite(ev, "account")] + [cite(ev, n) for n in names])
        if f["principal_id"]:
            pid = make_id("p", "IAMUser", f["account"], f["principal_id"])
            return ("principal", pid, [cite(ev, "identity_type"), cite(ev, "account"), cite(ev, "principal_id")]
                    + ([cite(ev, "arn")] if f["arn"] else []))
        if f["arn"]:
            return ("arn_only", f["arn"], [cite(ev, "identity_type"), cite(ev, "account"), cite(ev, "arn")])
        return ("unresolved", "caller_identity_incomplete", None)

    def _no_parent(self, act, category, reason, **extra):
        act["parent"] = {"kind": None, "category": category, "reason": reason, **extra}
        self.unresolved.append({"subject": act["action_id"], "kind": "issuance_parent", "category": category,
                                "reason": reason, **extra})

    def _parents(self):
        self.principals = {}
        arn_only = []
        for act in sorted(list(self.by_tuple.values()) + self.keyless, key=lambda a: a["action_id"]):
            callers, reasons, accounts, conflicts = {}, [], set(), []
            caller_pids, owner_pids, user_arns, names = set(), set(), set(), []
            for vid in act["views"]:
                ev = self.events[vid]
                f = ev["f"]
                kind, ident, evidence = self._caller(ev)
                if f["identity_type"] == "IAMUser" and f["arn"]:
                    user_arns.add(f["arn"])
                if kind in ("group", "principal"):
                    callers.setdefault((kind, ident), (ev, evidence))
                    accounts.add(f["account"])
                    if f["principal_id"]:
                        caller_pids.add(f["principal_id"])
                elif kind == "conflict":
                    conflicts.append(vid)
                elif kind == "arn_only":
                    names.append((ev, ident, evidence))
                    accounts.add(f["account"])
                else:
                    reasons.append(ident)
                    if f["identity_type"] == "AWSAccount":
                        if f["account"]:
                            accounts.add(f["account"])
                        if f["principal_id"]:
                            owner_pids.add(f["principal_id"])
            if conflicts or len(user_arns) > 1 or (owner_pids and caller_pids and owner_pids != caller_pids):
                self._no_parent(act, "CONFLICTED", "caller_identity_conflict", events=sorted(act["views"]))
            elif (callers or names) and (len(callers) > 1 or len(accounts) > 1):
                self._no_parent(act, "CONFLICTED", "context_conflict")
            elif callers:
                (kind, ident), (ev, evidence) = next(iter(callers.items()))
                self.parent[act["action_id"]] = (kind, ident)
                act["parent"] = {"kind": kind, "id": ident}
                self.links.append({"kind": "parent", "rule": "R3", "category": "DIRECT_FIELD", "from": ident,
                                   "to": act["action_id"], "evidence": evidence})
                if kind == "principal":
                    f = ev["f"]
                    node = self.principals.setdefault(ident, {
                        "principal_id": ident, "type": "IAMUser", "account": f["account"],
                        "recorded_principal_id": f["principal_id"], "arns": [], "user_names": [], "events": []})
                    for key, value in (("arns", f["arn"]), ("user_names", f["user_name"]), ("events", ev["event_id"])):
                        if value and value not in node[key]:
                            node[key].append(value)
            elif names:
                arn_only.append((act, names[0][0], names[0][1]))
            else:
                self._no_parent(act, "UNRESOLVED", sorted(set(reasons))[0])
        for node in self.principals.values():
            for key in ("arns", "user_names", "events"):
                node[key].sort()
        by_arn = {}
        for node in self.principals.values():
            for arn in node["arns"]:
                by_arn.setdefault((node["account"], arn), []).append(node["principal_id"])
        for (account, arn), ids in sorted(by_arn.items()):
            if len(ids) > 1:
                self.notes.append({"code": "arn_used_by_several_principal_ids", "arn": arn, "principals": sorted(ids)})
        limit = self.limits.candidates
        for act, ev, arn in arn_only:
            cands = sorted(by_arn.get((ev["f"]["account"], arn), []))
            self._no_parent(act, "CANDIDATE_ONLY" if cands else "UNRESOLVED", "principal_id_missing",
                            candidates=cands[:limit], candidates_truncated=len(cands) > limit)
        for act in self.keyless:
            roles = {act["role_arn"]} if act["role_arn"] else set()
            act_ns = self.merged[act["action_id"]][0]["time_ns"]
            matches = []
            for t, g in self.groups.items():
                if self.origin[g["group_id"]]["category"] == "EXACT_KEY_JOIN":
                    continue
                g_roles, g_sessions, first = self._context([self.events[e] for e in g["members"]])
                if act["target_account"] and act["target_account"] != g["account"]:
                    continue
                if roles and g_roles and not roles & g_roles:
                    continue
                if act["session_name"] and g_sessions and act["session_name"] not in g_sessions:
                    continue
                if act_ns > first:
                    continue
                matches.append(g["group_id"])
            matches.sort()
            self.unresolved.append({"subject": act["action_id"], "kind": "issued_credential",
                                    "category": "CANDIDATE_ONLY" if matches else "UNRESOLVED",
                                    "reason": "issued_key_missing",
                                    "candidates": matches[:self.limits.candidates],
                                    "candidates_truncated": len(matches) > self.limits.candidates})

    def _chains(self):
        by_id = {g["group_id"]: g for g in self.groups.values()}
        for g in sorted(by_id.values(), key=lambda x: x["group_id"]):
            nodes, hops, cur, seen = [g["group_id"]], 0, g, set()
            status, stop = "incomplete", None
            while True:
                seen.add(cur["group_id"])
                origin = self.origin[cur["group_id"]]
                if origin["category"] != "EXACT_KEY_JOIN":
                    stop = f"origin {origin['category']} {origin['reason']}"
                    break
                act_id = origin["action_id"]
                nodes.insert(0, act_id)
                hops += 1
                parent = self.parent.get(act_id)
                if parent is None:
                    act = self.actions[act_id]
                    stop = f"parent {act['parent']['category']} {act['parent']['reason']}"
                    break
                kind, ident = parent
                nodes.insert(0, ident)
                if kind == "principal":
                    status = "complete"
                    break
                if ident in seen:
                    stop = "cycle"
                    break
                if hops >= 2:
                    stop = "beyond_profile_depth"
                    break
                cur = by_id[ident]
            g["chain"] = {"nodes": nodes, "hops": hops, "status": status, "stops_because": stop}
            self.chains.append({"group_id": g["group_id"], **g["chain"]})

    def _unresolved_events(self):
        all_actions = sorted(list(self.by_tuple.values()) + self.keyless, key=lambda a: a["action_id"])
        for eid in self.ungrouped:
            ev = self.events[eid]
            roles, sessions, when = self._context([ev])
            cands, truncated = self._candidates(all_actions, ev["f"]["account"], roles, sessions, when)
            self.unresolved.append({"subject": eid, "kind": "event_credential",
                                    "category": "CANDIDATE_ONLY" if cands else "UNRESOLVED",
                                    "reason": "activity_key_missing", "missing": {
                                        k: ev["missing"].get(k, "value") for k in ("account", "access_key")},
                                    "candidates": cands, "candidates_truncated": truncated})
        for eid in sorted(self.conflicts):
            claims = set()
            for v in self.conflicts[eid]:
                if v and v["f"]["identity_type"] == "AssumedRole" and v["f"]["account"] and v["f"]["access_key"]:
                    t = (v["f"]["account"], v["f"]["access_key"])
                    claims.add(self.groups[t]["group_id"] if t in self.groups else make_id("g", *t))
            self.unresolved.append({"subject": eid, "kind": "event_record", "category": "CONFLICTED",
                                    "reason": "record_conflict", "candidates": sorted(claims)})
