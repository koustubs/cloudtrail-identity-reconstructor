import copy
import gzip
import json


def _set(doc, pointer, value):
    parts = pointer[1:].split("/")
    node = doc
    for p in parts[:-1]:
        node = node[p]
    node[parts[-1]] = value


def _remove(doc, pointer):
    parts = pointer[1:].split("/")
    node = doc
    for p in parts[:-1]:
        node = node[p]
    node.pop(parts[-1], None)


def _record(spec, templates):
    rec = copy.deepcopy(templates[spec["from"]])
    for pointer, value in spec.get("set", {}).items():
        _set(rec, pointer, copy.deepcopy(value))
    for pointer in spec.get("remove", []):
        _remove(rec, pointer)
    return rec


def _line(spec, templates):
    if "raw" in spec:
        return spec["raw"].encode("utf-8")
    build = spec.get("build")
    if build == "bad_utf8":
        return b'{"eventID": "bad-\xff\xfe-bytes"}'
    if build == "deep":
        return ('{"eventID": "deep", "x": ' + "[" * spec["depth"] + "]" * spec["depth"] + "}").encode()
    if build == "unterminated":
        return b'{"eventID": "' + b"\\\\" * (spec["bytes"] // 2)
    if build == "padded":
        rec = _record({"from": spec["from"], "set": {"/eventID": "padded"}}, templates)
        rec["requestParameters"] = {"pad": "p" * spec["bytes"]}
        return json.dumps(rec).encode()
    return json.dumps(_record(spec, templates)).encode()


def build_file(spec, templates):
    if "text" in spec:
        return spec["text"].encode("utf-8")
    if "bomb_mib" in spec:
        body = b'{"Records": [{"pad": "' + b"a" * (spec["bomb_mib"] * 1024 * 1024) + b'"}]}'
        return gzip.compress(body, compresslevel=6, mtime=0)
    if "lookup_wrapper" in spec:
        inner = _record(spec["lookup_wrapper"], templates)
        return json.dumps({"Events": [{"EventId": inner["eventID"], "EventName": inner["eventName"],
                                       "CloudTrailEvent": json.dumps(inner)}]}).encode()
    if "lines" in spec:
        data = b"\n".join(_line(s, templates) for s in spec["lines"]) + b"\n"
    else:
        data = json.dumps({"Records": [_record(s, templates) for s in spec["records"]]}).encode()
    if spec.get("gzip"):
        data = gzip.compress(data, mtime=0)
        if spec.get("corrupt") == "truncate":
            data = data[: int(len(data) * 0.6)]
        elif spec.get("corrupt") == "crc":
            data = bytearray(data)
            data[-8] ^= 0xFF
            data = bytes(data)
    return data


def expand_cases(doc):
    by_id = {c["id"]: c for c in doc["list"]}
    out = []
    for case in doc["list"]:
        if "same_as" in case:
            base = by_id[case["same_as"]]
            files = list(reversed(base["files"])) if case.get("reverse_files") else base["files"]
            out.append({"id": case["id"], "files": files, "expect": base["expect"]})
        else:
            out.append(case)
    return out


def check_case(expect, exit_code, analysis):
    """Return a list of failed checks for one robustness case."""
    fails = []

    def want(name, got, exp):
        if got != exp:
            fails.append(f"{name}: expected {exp!r}, got {got!r}")

    want("exit", exit_code, expect["exit"])
    if analysis is None:
        fails.append("no analysis.json written")
        return fails
    want("state", analysis["completeness"]["state"], expect["state"])
    errors = {i["alias"]: i["error"]["code"] for i in analysis["inputs"] if "error" in i}
    if "input_errors" in expect:
        want("input_errors", errors, expect["input_errors"])
    for key in ("rejected_by_code", "out_of_scope_by_code"):
        if key in expect:
            want(key, analysis["counts"][key], expect[key])
    for key, value in expect.get("counts", {}).items():
        want(f"counts.{key}", analysis["counts"][key], value)
    groups = {g["access_key"]: g for g in analysis["groups"]}
    for key, o in expect.get("origins", {}).items():
        got = groups.get(key, {}).get("origin", {})
        for field, value in o.items():
            want(f"origin {key} {field}", got.get(field), value)
    events = {e["event_id"]: e for e in analysis["events"]}
    for eid, t in expect.get("event_times", {}).items():
        want(f"event_time {eid}", events.get(eid, {}).get("event_time"), t)
    for eid, t in expect.get("creation_dates", {}).items():
        want(f"creation_date {eid}", events.get(eid, {}).get("fields", {}).get("creation_date_utc"), t)
    for eid, note in expect.get("notes", {}).items():
        if note not in events.get(eid, {}).get("notes", []):
            fails.append(f"note {note} missing on {eid}")
    if "conflicted" in expect:
        want("conflicted", sorted(c["event_id"] for c in analysis["conflicts"]), expect["conflicted"])
    return fails
