import copy
import gzip
import hashlib
import json
import random

SAMPLING = ("per scenario, round(rate * n) distinct eventIDs are drawn without replacement with "
            "random.Random(f'loss:{rate}:{seed}:{scenario}') from the eventIDs in ledger order; "
            "every copy of a drawn eventID is removed")


def layout_complete(records):
    files = {}
    for r in records:
        files.setdefault(f"events-{r['scenario']}.json", []).append(r)
    return files


def layout_shuffled(records, seed, parts=3):
    rng = random.Random(f"shuffle:{seed}")
    order = records[:]
    rng.shuffle(order)
    names = ["part-1.json.gz", "part-2.jsonl", "part-3.json"][:parts]
    return {name: order[i::parts] for i, name in enumerate(names)}


def layout_duplicated(records, seed, fraction):
    rng = random.Random(f"duplicate:{seed}")
    files = layout_complete(records)
    picked = rng.sample(records, round(fraction * len(records)))
    files["overlap.jsonl"] = picked
    first = sorted(files)[0]
    files[first.replace(".json", "-again.json")] = files[first]
    return files, [{"event_id": r["record"]["eventID"], "file": "overlap.jsonl"} for r in picked], \
        {"repeated_file": first.replace(".json", "-again.json"), "same_bytes_as": first}


def _ids_by_scenario(records):
    out = {}
    for r in records:
        ids = out.setdefault(r["scenario"], [])
        if r["record"]["eventID"] not in ids:
            ids.append(r["record"]["eventID"])
    return out


def _removed_entry(r):
    return {"scenario": r["scenario"], "logical": r["logical"], "event_id": r["record"]["eventID"],
            "kind": "issuance" if r["record"]["eventName"] == "AssumeRole" else "activity",
            "identity_type": r["identity_type"]}


def drop_event_ids(records, ids):
    removed, kept, seen = [], [], set()
    for r in records:
        eid = r["record"]["eventID"]
        if eid in ids:
            if eid not in seen:
                removed.append(_removed_entry(r))
                seen.add(eid)
        else:
            kept.append(r)
    return kept, removed


def loss(records, rate, seed):
    chosen = set()
    for scenario, ids in sorted(_ids_by_scenario(records).items()):
        rng = random.Random(f"loss:{rate}:{seed}:{scenario}")
        chosen.update(rng.sample(ids, round(rate * len(ids))))
    return drop_event_ids(records, chosen)


def drop_logical(records, targets):
    ids = {r["record"]["eventID"] for r in records if r["logical"] in targets.get(r["scenario"], [])}
    return drop_event_ids(records, ids)


FIELD_POINTERS = {"issued_key": ("responseElements", "credentials", "accessKeyId"),
                  "access_key": ("userIdentity", "accessKeyId"),
                  "principal_id": ("userIdentity", "principalId")}


def drop_fields(records, targets):
    out, changes = [], []
    want = {(t["scenario"], t["event"]): t for t in targets}
    for r in records:
        t = want.get((r["scenario"], r["logical"]))
        if t is None:
            out.append(r)
            continue
        r = copy.deepcopy(r)
        *parents, leaf = FIELD_POINTERS[t["field"]]
        node = r["record"]
        for p in parents:
            node = node[p]
        if t["state"] == "absent":
            node.pop(leaf, None)
        else:
            node[leaf] = "" if t["state"] == "empty" else None
        entry = {"scenario": r["scenario"], "logical": r["logical"], "event_id": r["record"]["eventID"],
                 "field": t["field"], "pointer": "/" + "/".join(FIELD_POINTERS[t["field"]]), "state": t["state"]}
        if entry not in changes:
            changes.append(entry)
        out.append(r)
    return out, changes


def encode(name, records):
    recs = [r["record"] for r in records]
    if ".jsonl" in name:
        data = "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n" for r in recs)
        data = data.encode("utf-8")
    else:
        data = json.dumps({"Records": recs}, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return gzip.compress(data, mtime=0) if name.endswith(".gz") else data


def write_inputs(folder, files):
    info = {}
    for name in sorted(files):
        data = encode(name, files[name])
        (folder / name).write_bytes(data)
        carrier = "jsonl" if ".jsonl" in name else "records"
        info[name] = {"carrier": carrier, "gzip": name.endswith(".gz"), "records": len(files[name]),
                      "sha256": hashlib.sha256(data).hexdigest()}
    return info
