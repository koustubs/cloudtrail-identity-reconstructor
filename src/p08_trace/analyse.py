import json
import platform
import sys
from collections import Counter
from datetime import datetime, timezone
from importlib import resources

from . import PROFILE, SCHEMA, __version__
from .acquire import Limits, acquire
from .model import Rejected, normalise
from .rules import RULES, Reconstruction

LIMITATIONS = [
    "Results describe the supplied files only. They do not authenticate AWS origin or prove the logs are complete.",
    "A credential group is a recorded access key in one account. It does not identify a person.",
    "An IAMUser parent is the recorded principal, not the human operating it.",
    "A missing record can come from loss, filtering, collection scope or an incomplete export. "
    "Absence is never read as proof that nothing happened.",
    "Session labels, source identity, source address, user agent, Region and timing never create a join on their own.",
    "Only sts AssumeRole issuance is linked. Other issuing APIs are counted and reported as outside the profile.",
    "Times are compared as exact instants (up to nanoseconds). The event_time text is for display only.",
]


def build_info():
    try:
        return json.loads(resources.files("p08_trace").joinpath("_build_info.json").read_text("utf-8"))
    except (FileNotFoundError, ValueError, OSError):
        return {"source_commit": None, "dirty": None}


def _order(ref):
    return (ref["input_sha256"], ref.get("line", 0), int(ref.get("pointer", "/x/0").rsplit("/", 1)[-1] or 0))


def _compact(ev):
    out = {k: ev[k] for k in ("event_id", "event_hash", "event_version", "event_time", "event_time_raw",
                              "event_source", "event_name", "read_only", "notes", "occurrences")}
    out["fields"] = {k: v for k, v in ev["f"].items() if v is not None}
    out["missing"] = ev["missing"]
    return out


def analyse(paths, limits=None):
    started = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    limits = limits or Limits()
    acq = acquire(paths, limits)
    rejected, out_of_scope = Counter(acq.rejected), Counter()
    rejected_ids = set()
    slots = {}
    for occ in acq.occurrences:
        ref = {"input_sha256": occ.input_sha256, "input": occ.alias, **occ.position}
        try:
            ev = normalise(occ.record)
        except Rejected as exc:
            (out_of_scope if exc.out_of_scope else rejected)[exc.code] += 1
            acq.diag({"level": "record", "input": occ.alias, "input_sha256": occ.input_sha256,
                      "position": occ.position, "code": exc.code, "pointer": exc.pointer, "message": str(exc),
                      "out_of_scope": exc.out_of_scope})
            eid = occ.record.get("eventID")
            if isinstance(eid, str) and not exc.out_of_scope:
                rejected_ids.add(eid)
            continue
        slot = slots.setdefault(ev["event_id"], {}).setdefault(occ.event_hash, {"ev": ev, "occ": []})
        slot["occ"].append(ref)

    events, conflicts, conflict_out = {}, {}, []
    for eid in sorted(slots):
        variants = slots[eid]
        for h, slot in variants.items():
            slot["ev"]["event_hash"] = h
            slot["ev"]["occurrences"] = sorted(slot["occ"], key=_order)
        if len(variants) == 1 and eid not in rejected_ids:
            events[eid] = next(iter(variants.values()))["ev"]
            continue
        conflicts[eid] = [s["ev"] for s in variants.values()] + ([None] if eid in rejected_ids else [])
        conflict_out.append({"event_id": eid, "rejected_variant": eid in rejected_ids,
                             "variants": [{"event_hash": h, "occurrences": s["ev"]["occurrences"],
                                           "fields": {k: v for k, v in s["ev"]["f"].items() if v is not None}}
                                          for h, s in sorted(variants.items())]})

    rec = Reconstruction(events, conflicts, limits).run()
    accepted_occ = sum(len(s["occ"]) for v in slots.values() for s in v.values())
    variant_count = sum(len(v) for v in slots.values())
    identity_types = Counter(ev["f"]["identity_type"] for ev in events.values())
    obs_status = Counter(o["status"] for o in rec.observations)
    origin_cat = Counter(g["origin"]["category"] for g in rec.groups.values())
    all_times = sorted((s["ev"]["ns"]["event"], s["ev"]["event_time"]) for v in slots.values() for s in v.values())
    ties = Counter(ev["ns"]["event"] for ev in events.values())

    counts = {
        "input_files_supplied": len(acq.inputs),
        "input_files_read": sum(1 for i in acq.inputs if i["status"] == "ok"),
        "input_files_duplicate": sum(1 for i in acq.inputs if i["status"] == "duplicate_input"),
        "input_files_failed": sum(1 for i in acq.inputs if i["status"] in ("failed", "skipped")),
        "occurrences": len(acq.occurrences),
        "accepted_occurrences": accepted_occ,
        "duplicate_occurrences": accepted_occ - variant_count,
        "unique_events": len(events),
        "conflicted_event_ids": len(conflicts),
        "conflict_variants": sum(len(c["variants"]) for c in conflict_out),
        "rejected_records": sum(rejected.values()),
        "rejected_by_code": dict(sorted(rejected.items())),
        "out_of_scope_records": sum(out_of_scope.values()),
        "out_of_scope_by_code": dict(sorted(out_of_scope.items())),
        "events_by_identity_type": dict(sorted(identity_types.items())),
        "supported_activity_events": identity_types.get("AssumedRole", 0),
        "unsupported_identity_events": sum(n for t, n in identity_types.items() if t != "AssumedRole"),
        "activity_without_usable_key": len(rec.ungrouped),
        "credential_groups": len(rec.groups),
        "issuance_records": dict(sorted(obs_status.items())),
        "issuance_actions": len(rec.actions),
        "exact_origin_links": origin_cat.get("EXACT_KEY_JOIN", 0),
        "conflicted_origins": origin_cat.get("CONFLICTED", 0),
        "candidate_only_origins": origin_cat.get("CANDIDATE_ONLY", 0),
        "unresolved_origins": origin_cat.get("UNRESOLVED", 0),
        "parent_links": sum(1 for link in rec.links if link["kind"] == "parent"),
        "complete_chains": sum(1 for c in rec.chains if c["status"] == "complete"),
        "two_hop_chains": sum(1 for c in rec.chains if c["status"] == "complete" and c["hops"] == 2),
        "unresolved_items": len(rec.unresolved),
        "events_sharing_a_timestamp": sum(n for n in ties.values() if n > 1),
    }
    if acq.incomplete:
        state = "incomplete"
    elif counts["rejected_records"]:
        state = "partial"
    else:
        state = "complete"
    groups = sorted(rec.groups.values(), key=lambda g: g["group_id"])
    return {
        "schema": SCHEMA,
        "profile": PROFILE,
        "rules": RULES,
        "tool": {"name": "p08-trace", "version": __version__, **build_info()},
        "execution": {"started": started, "finished": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                      "python": sys.version.split()[0], "platform": platform.platform()},
        "limits": vars(limits),
        "inputs": acq.inputs,
        "completeness": {"state": state, "reasons": acq.incomplete,
                         "rejected_records": counts["rejected_records"]},
        "window": {"first_event_time": all_times[0][1] if all_times else None,
                   "last_event_time": all_times[-1][1] if all_times else None,
                   "note": "acquisition window is the span of event times in the supplied files only, "
                           "ordered by instant"},
        "scope": "explicitly supplied local files; management events; AssumedRole credential groups; "
                 "sts AssumeRole issuance; role chains up to two hops",
        "counts": counts,
        "diagnostics": acq.diagnostics,
        "diagnostics_dropped": acq.diagnostics_dropped,
        "events": [_compact(events[e]) for e in sorted(events)],
        "conflicts": conflict_out,
        "groups": groups,
        "issuance_records": sorted(rec.observations, key=lambda o: o["event_id"]),
        "issuance_actions": sorted(rec.actions.values(), key=lambda a: a["action_id"]),
        "principals": sorted(rec.principals.values(), key=lambda p: p["principal_id"]),
        "links": sorted(rec.links, key=lambda x: (x["kind"], x["to"], x["from"])),
        "chains": rec.chains,
        "unresolved": sorted(rec.unresolved, key=lambda u: (u["kind"], u["subject"])),
        "notes": rec.notes,
        "limitations": LIMITATIONS,
    }
