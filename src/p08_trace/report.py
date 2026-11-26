import re

_MD_SPECIAL = re.compile(r"([\\`*_{}\[\]()#+!|~])")
_MERMAID_SAFE = re.compile(r"[A-Za-z0-9 ._:/@=,+-]")


def md(text):
    text = "" if text is None else str(text)
    text = text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _MD_SPECIAL.sub(r"\\\1", text.replace("\r", " ").replace("\n", " "))


def mermaid_label(text):
    return "".join(ch if _MERMAID_SAFE.fullmatch(ch) else f"#{ord(ch)};" for ch in str(text))


def _short(value, n=24):
    value = str(value)
    return value if len(value) <= n else value[: n - 3] + "..."


class View:
    def __init__(self, analysis):
        self.a = analysis
        self.events = {e["event_id"]: e for e in analysis["events"]}
        self.groups = {g["group_id"]: g for g in analysis["groups"]}
        self.actions = {a["action_id"]: a for a in analysis["issuance_actions"]}
        self.principals = {p["principal_id"]: p for p in analysis["principals"]}
        self.member_of = {}
        for g in analysis["groups"]:
            for e in g["members"]:
                self.member_of[e] = g["group_id"]
        self.links = analysis["links"]
        self.unresolved = {}
        for u in analysis["unresolved"]:
            self.unresolved.setdefault(u["subject"], []).append(u)

    def label(self, node):
        if node in self.groups:
            g = self.groups[node]
            arn = g["assertions"].get("arn", [None])[0]
            return f"credential {_short(g['access_key'], 20)} in {g['account']}" + (f" ({arn})" if arn else "")
        if node in self.actions:
            a = self.actions[node]
            return f"AssumeRole {a['role_name'] or '?'} / {a['session_name'] or '?'} at {a['time']} ({a['views'][0]})"
        if node in self.principals:
            p = self.principals[node]
            names = f" ({', '.join(p['arns'])})" if p.get("arns") else ""
            return f"IAMUser {p['recorded_principal_id']} in {p['account']}{names}"
        if node in self.events:
            e = self.events[node]
            return f"{e['event_name']} {node}"
        return node

    def chain_edges(self, chain):
        nodes = chain["nodes"]
        return list(zip(nodes, nodes[1:]))


def _mermaid(view, nodes, solid, dashed):
    ids = {n: f"n{i}" for i, n in enumerate(nodes)}
    lines = ["```mermaid", "flowchart LR"]
    for n in nodes:
        lines.append(f'  {ids[n]}["{mermaid_label(view.label(n))}"]')
    for a, b in solid:
        lines.append(f"  {ids[a]} --> {ids[b]}")
    for a, b in dashed:
        lines.append(f"  {ids[a]} -.-> {ids[b]}")
    lines.append("```")
    return lines


def _pick_supported(analysis):
    complete = [c for c in analysis["chains"] if c["status"] == "complete"]
    if not complete:
        return None
    return sorted(complete, key=lambda c: (-c["hops"], c["group_id"]))[0]


def _pick_unresolved(analysis):
    order = {"CANDIDATE_ONLY": 0, "CONFLICTED": 1, "UNRESOLVED": 2}
    items = [u for u in analysis["unresolved"] if u["kind"] in ("group_origin", "event_credential")]
    if not items:
        return None
    return sorted(items, key=lambda u: (order[u["category"]], u["kind"], u["subject"]))[0]


def render_markdown(analysis):
    view = View(analysis)
    c = analysis["counts"]
    out = ["# p08-trace analysis", ""]
    out.append(f"Profile `{analysis['profile']}`, tool {analysis['tool']['version']}, "
               f"source commit `{analysis['tool'].get('source_commit') or 'unknown'}`.")
    comp = analysis["completeness"]
    out.append(f"Completeness: **{comp['state']}**" + (
        f" ({', '.join(md(r['input'] + ': ' + r['code']) for r in comp['reasons'])})" if comp["reasons"] else "") + ".")
    w = analysis["window"]
    out.append(f"Event time window in the supplied files: {w['first_event_time']} to {w['last_event_time']}.")
    out.append("")

    out.append("## A supported chain")
    chain = _pick_supported(analysis)
    if chain:
        edges = view.chain_edges(chain)
        out.append(f"Credential group `{chain['group_id']}` traces back {chain['hops']} issuance hop(s) to a "
                   "recorded principal. Every edge below is an exact field match.")
        out.append("")
        out += _mermaid(view, chain["nodes"], edges, [])
        out.append("")
        out.append("| from | to | rule | category | cited fields |")
        out.append("| --- | --- | --- | --- | --- |")
        for a, b in edges:
            for link in view.links:
                if link["from"] == a and link["to"] == b:
                    cited = "; ".join(f"{_short(e['event_id'], 14)} {e['pointer']}" for e in link["evidence"])
                    out.append(f"| {md(_short(view.label(a), 40))} | {md(_short(view.label(b), 40))} | "
                               f"{link['rule']} | {link['category']} | {md(cited)} |")
    else:
        out.append("No chain in these files reaches a recorded principal through exact edges only.")
    out.append("")

    out.append("## An unresolved case")
    item = _pick_unresolved(analysis)
    if item:
        out.append(f"`{item['subject']}` ({item['kind']}) is **{item['category']}** because "
                   f"`{item['reason']}`. Candidates are drawn dashed and are not joins.")
        out.append("")
        cands = item.get("candidates", [])[:5]
        out += _mermaid(view, [item["subject"]] + cands, [], [(cnd, item["subject"]) for cnd in cands])
    else:
        out.append("Nothing in these files is unresolved.")
    out.append("")

    out.append("## Counts")
    out.append("| count | value |")
    out.append("| --- | --- |")
    for key, value in c.items():
        if isinstance(value, dict):
            value = ", ".join(f"{k}={v}" for k, v in value.items()) or "none"
        out.append(f"| {md(key)} | {md(value)} |")
    out.append("")

    reasons = {}
    for u in analysis["unresolved"]:
        k = (u["kind"], u["category"], u["reason"])
        reasons[k] = reasons.get(k, 0) + 1
    out.append("## Unresolved and conflicted items by reason")
    out.append("| kind | category | reason | items |")
    out.append("| --- | --- | --- | --- |")
    for (kind, cat, reason), n in sorted(reasons.items()):
        out.append(f"| {kind} | {cat} | {md(reason)} | {n} |")
    out.append("")

    out.append("## Inputs")
    out.append("| alias | status | carrier | sha256 | records |")
    out.append("| --- | --- | --- | --- | --- |")
    for i in analysis["inputs"]:
        status = i["status"] + (f" ({i['error']['code']})" if "error" in i else "")
        out.append(f"| {md(i['alias'])} | {md(status)} | {md(i.get('carrier', ''))} | "
                   f"`{i.get('sha256', '')[:16]}` | {i.get('records', 0)} |")
    out.append("")
    out.append("## What this does not show")
    out += [f"- {md(line)}" for line in analysis["limitations"]]
    out.append("")
    return "\n".join(out)


def _issuance_lines(view, analysis, event_id):
    rec = next((o for o in analysis["issuance_records"] if o["event_id"] == event_id), None)
    if rec is None:
        return ["3. issuance: this record is not an issuance", "4. edges: none for this event as activity"]
    out = [f"3. issuance: this record is a view of an issuance, status {rec['status']}, views {', '.join(rec['views'])}"]
    for d in rec.get("disagreements", []):
        vals = "; ".join(f"{v['value']!r} in {', '.join(v['events'])}" for v in d["values"])
        out.append(f"   - views disagree on {d['field']}: {vals}")
    act = next((a for a in view.actions.values() if event_id in a["views"]), None)
    if act is None:
        out.append("4. edges: no issuance action, so no origin or parent link")
        return out
    p = act["parent"]
    if p.get("kind"):
        out.append(f"4. edges: parent {p['kind']} {view.label(p['id'])}")
    else:
        out.append(f"4. edges: parent {p['category']} ({p['reason']})"
                   + (f", candidates: {', '.join(view.label(c) for c in p['candidates'][:10])}" if p.get("candidates") else ""))
    return out


def explain(analysis, event_id):
    view = View(analysis)
    lines = []
    ev = view.events.get(event_id)
    conflict = next((c for c in analysis["conflicts"] if c["event_id"] == event_id), None)
    if ev is None and conflict is None:
        return None
    lines.append(f"event {event_id}")
    occs = ev["occurrences"] if ev else [o for v in conflict["variants"] for o in v["occurrences"]]
    lines.append("1. source records:")
    for o in occs:
        where = f"line {o['line']} (byte {o['byte_offset']})" if "line" in o else f"pointer {o['pointer'] or '(whole file)'}"
        lines.append(f"   - {o['input']} sha256 {o['input_sha256'][:16]} {where}")
    if conflict:
        lines.append(f"2. grouping: not grouped, the eventID has {len(conflict['variants'])} conflicting variants"
                     + (" and a rejected variant" if conflict["rejected_variant"] else ""))
        lines.append("3. issuance: not assessed for a conflicted record")
        lines.append("4. edges: none")
        lines.append("5. declined: choosing a variant by file order or time")
        return "\n".join(lines) + "\n"
    gid = view.member_of.get(event_id)
    f = ev["fields"]
    if gid:
        g = view.groups[gid]
        lines.append(f"2. grouping: rule R1, group {gid}, {len(g['members'])} member(s), because "
                     f"/userIdentity/accountId={g['account']} and /userIdentity/accessKeyId={g['access_key']} "
                     "are equal across them")
        origin = g["origin"]
        if origin["category"] == "EXACT_KEY_JOIN":
            act = view.actions[origin["action_id"]]
            lines.append(f"3. issuance: observed, action {act['action_id']} from event(s) {', '.join(act['views'])}")
        else:
            extra = origin.get("candidates") or origin.get("events") or []
            lines.append(f"3. issuance: {origin['category']} ({origin['reason']})"
                         + (f", related: {', '.join(extra[:10])}" if extra else ""))
        lines.append("4. edges:")
        nodes = g["chain"]["nodes"]
        for a, b in zip(nodes, nodes[1:]):
            for link in view.links:
                if link["from"] == a and link["to"] == b:
                    cited = ", ".join(f"{e['event_id']}{e['pointer']}={e['value']}" for e in link["evidence"])
                    lines.append(f"   - {link['rule']} {link['category']} {a} -> {b}: {cited}")
        if g["chain"]["stops_because"]:
            lines.append(f"   - chain stops: {g['chain']['stops_because']}")
        if g["inconsistencies"]:
            lines.append(f"   - group has {len(g['inconsistencies'])} inconsistent assertion(s)")
    elif f.get("identity_type") != "AssumedRole":
        lines.append(f"2. grouping: identity type {f.get('identity_type')} is outside the relationship profile")
        lines.extend(_issuance_lines(view, analysis, event_id))
    else:
        item = next((u for u in view.unresolved.get(event_id, []) if u["kind"] == "event_credential"), None)
        lines.append(f"2. grouping: not grouped, account/key states {item['missing'] if item else '?'}")
        if item and item["candidates"]:
            lines.append(f"3. issuance: candidates only ({len(item['candidates'])}): {', '.join(item['candidates'][:10])}")
        else:
            lines.append("3. issuance: absent, no compatible issuance observed")
        lines.append("4. edges: none")
    lines.append("5. declined: naming a person, treating labels, source identity, address or timing as a join, "
                 "and claiming the logs are complete")
    return "\n".join(lines) + "\n"
