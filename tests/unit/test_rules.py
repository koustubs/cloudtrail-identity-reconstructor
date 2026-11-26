import random

from p08_trace.acquire import Limits

from conftest import assume_role, assumed, event, group_members, iam_user, origin_of, views_of

ACCT = "000123456789"
OTHER = "999988887777"


def session(key, role="reader", sess="nightly", path="/", t="2026-03-01T00:01:00Z", region="us-east-1",
            acct=ACCT, si=None, eid=None, creation="2026-03-01T00:00:00Z"):
    return event(assumed(acct, key, role, sess, path, si, creation), t=t, region=region, eid=eid)


def issue(key, role="reader", sess="nightly", path="/", t="2026-03-01T00:00:00Z", caller=None, eid=None, **kw):
    return assume_role(caller or iam_user(ACCT, "bob"), ACCT, role, sess, key, path, t=t, eid=eid, **kw)


def relationships(a):
    return (group_members(a),
            sorted((g["account"], g["access_key"], g["origin"]["category"], g["origin"]["reason"],
                    tuple(views_of(a, g["origin"]["action_id"])) if "action_id" in g["origin"] else None)
                   for g in a["groups"]),
            sorted((u["kind"], u["subject"], u["category"], u["reason"]) for u in a["unresolved"]))


def test_a1_a6_complete_session_across_regions(run):
    recs = [issue("K1", path="/ops/build/", eid="iss")] + [
        session("K1", path="/ops/build/", region=r, eid=f"e{i}", t=f"2026-03-01T00:0{i + 1}:00Z")
        for i, r in enumerate(["us-east-1", "eu-west-1", "ap-south-1"])]
    a = run(recs)
    assert group_members(a) == [["e0", "e1", "e2"]]
    o = origin_of(a, "K1")
    assert o["category"] == "EXACT_KEY_JOIN" and views_of(a, o["action_id"]) == ["iss"]
    assert a["groups"][0]["regions"] == ["ap-south-1", "eu-west-1", "us-east-1"]
    link = next(x for x in a["links"] if x["kind"] == "origin")
    assert {e["pointer"] for e in link["evidence"]} >= {"/responseElements/credentials/accessKeyId",
                                                         "/userIdentity/accessKeyId", "/userIdentity/accountId"}
    assert a["chains"][0]["status"] == "complete"


def test_a2_a3_order_split_and_duplicates_do_not_change_relationships(run):
    recs = [issue("K1", eid="i1"), issue("K2", eid="i2", t="2026-03-01T00:00:05Z")]
    recs += [session(k, eid=f"{k}-{n}", t=f"2026-03-01T00:0{n + 1}:00Z") for k in ("K1", "K2") for n in range(3)]
    base = run(recs)
    rng = random.Random(7)
    shuffled = recs[:]
    rng.shuffle(shuffled)
    split = run(shuffled[:3], shuffled[3:], carrier="jsonl")
    dup = run(recs, recs[:4], recs)
    assert relationships(base) == relationships(split) == relationships(dup)
    assert dup["counts"]["unique_events"] == base["counts"]["unique_events"]
    assert dup["counts"]["duplicate_occurrences"] == 4
    assert dup["counts"]["input_files_duplicate"] == 1


def test_a4_a5_label_reuse_never_merges(run):
    overlap = [issue("K1", eid="i1"), issue("K2", eid="i2"), session("K1", eid="x"), session("K2", eid="y")]
    a = run(overlap)
    assert group_members(a) == [["x"], ["y"]]
    seq = [issue("K3", eid="j1", source_identity="carol"), session("K3", eid="p", si="carol"),
           issue("K4", eid="j2", t="2026-03-01T05:00:00Z", source_identity="carol"), session("K4", eid="q", t="2026-03-01T05:01:00Z", si="carol")]
    b = run(seq)
    assert group_members(b) == [["p"], ["q"]]
    assert all(g["origin"]["category"] == "EXACT_KEY_JOIN" for g in b["groups"])


def test_b1_two_hop_chain_and_b2_missing_middle(run):
    user = iam_user(ACCT, "dave")
    hop_a = assumed(ACCT, "KA", "hop-a", "dave")
    i1 = assume_role(user, ACCT, "hop-a", "dave", "KA", eid="i1")
    i2 = assume_role(hop_a, ACCT, "hop-b", "dave", "KB", path="/chain/", t="2026-03-01T00:02:00Z", eid="i2")
    use = session("KB", role="hop-b", sess="dave", path="/chain/", t="2026-03-01T00:03:00Z", eid="u1")
    use2 = session("KB", role="hop-b", sess="dave", path="/chain/", t="2026-03-01T00:04:00Z", eid="u2",
                   region="us-west-2")
    a = run([use, use2, i2, i1])
    chain = next(c for c in a["chains"] if c["hops"] == 2)
    assert chain["status"] == "complete" and len(chain["nodes"]) == 5
    parent_link = next(x for x in a["links"] if x["kind"] == "parent" and x["to"] == chain["nodes"][3])
    assert [e["value"] for e in parent_link["evidence"]] == ["AssumedRole", ACCT, "KA"]
    assert a["counts"]["two_hop_chains"] == 1
    b = run([use, use2, i1])
    assert ["u1", "u2"] in group_members(b)
    assert origin_of(b, "KB")["reason"] == "no_observed_issuance"
    assert origin_of(b, "KB")["category"] == "UNRESOLVED"


def test_b3_issued_key_missing_is_candidate_only(run):
    a = run([issue(..., eid="i1"), session("K1", eid="u1")])
    o = origin_of(a, "K1")
    assert o["category"] == "CANDIDATE_ONLY" and o["reason"] == "issued_key_missing"
    assert [views_of(a, c) for c in o["candidates"]] == [["i1"]]
    assert a["counts"]["exact_origin_links"] == 0


def test_b4_blank_keys_never_share_a_group(run):
    recs = [issue("K1", eid="i1")] + [event(assumed(ACCT, k, "reader", "nightly"), eid=f"b{n}")
                                      for n, k in enumerate([..., "", None])]
    a = run(recs)
    assert a["groups"] == []
    items = [u for u in a["unresolved"] if u["kind"] == "event_credential"]
    assert sorted(u["subject"] for u in items) == ["b0", "b1", "b2"]
    assert sorted(u["missing"]["access_key"] for u in items) == ["absent", "empty", "null"]
    assert all(u["category"] == "CANDIDATE_ONLY" for u in items)


def test_b5_shared_context_does_not_merge(run):
    a = run([session("K1", si="alice", eid="x"), session("K2", si="alice", eid="y")])
    assert group_members(a) == [["x"], ["y"]]


def test_b6_failed_request_with_response_fields(run):
    a = run([issue("K9", eid="f1", error="AccessDenied"), session("K9", eid="u")])
    assert origin_of(a, "K9")["reason"] == "failed_request"
    assert origin_of(a, "K9")["category"] == "UNRESOLVED"
    rec = next(o for o in a["issuance_records"] if o["event_id"] == "f1")
    assert rec["status"] == "failed_request" and "response_fields_on_failed_request" in rec["notes"]
    assert not [x for x in a["links"] if x["kind"] == "origin"]


def test_c1_conflicting_copy(run):
    one = session("K1", eid="dup")
    other = session("K2", eid="dup")
    a = run([issue("K1", eid="i1"), one, session("K1", eid="ok")], [other])
    assert [c["event_id"] for c in a["conflicts"]] == ["dup"]
    assert group_members(a) == [["ok"]]
    u = next(u for u in a["unresolved"] if u["subject"] == "dup")
    assert u["category"] == "CONFLICTED" and len(u["candidates"]) == 2
    b = run([other], [issue("K1", eid="i1"), one, session("K1", eid="ok")])
    assert relationships(a) == relationships(b)


def test_c1_conflicting_issuance_record_blocks_link(run):
    i1 = issue("K1", eid="i1")
    i1b = issue("K1", eid="i1", t="2026-03-01T00:00:09Z")
    a = run([i1, session("K1", eid="u")], [i1b])
    o = origin_of(a, "K1")
    assert o["category"] == "CONFLICTED" and o["reason"] == "record_conflict"


def test_c2_shared_event_views(run):
    user = iam_user(OTHER, "gina")
    caller_view = assume_role(user, ACCT, "x-reader", "g", "KX", eid="view-caller", shared="shared-1", recipient=OTHER)
    owner_ident = {"type": "AWSAccount", "principalId": user["principalId"], "accountId": OTHER}
    owner_view = assume_role(owner_ident, ACCT, "x-reader", "g", "KX", eid="view-owner", shared="shared-1")
    a = run([caller_view, owner_view, session("KX", role="x-reader", sess="g", eid="u")])
    assert a["counts"]["unique_events"] == 3
    o = origin_of(a, "KX")
    assert o["category"] == "EXACT_KEY_JOIN" and views_of(a, o["action_id"]) == ["view-caller", "view-owner"]
    act = next(x for x in a["issuance_actions"] if x["action_id"] == o["action_id"])
    assert act["parent"]["kind"] == "principal"
    unrelated = assume_role(user, ACCT, "x-reader", "g", "KX", eid="third", shared="shared-2")
    b = run([caller_view, unrelated, session("KX", role="x-reader", sess="g", eid="u")])
    assert origin_of(b, "KX")["reason"] == "competing_issuances"


def test_c3_contradicting_assertions(run):
    wrong_role = event(assumed(ACCT, "K1", "decoy", "nightly"), eid="u", t="2026-03-01T00:02:00Z")
    a = run([issue("K1", eid="i1"), wrong_role])
    o = origin_of(a, "K1")
    assert o["category"] == "CONFLICTED" and o["reason"] == "context_conflict"
    checks = {p["check"] for p in o["problems"]}
    assert "role_arn==issuer_arn" in checks and "assumed_role_arn==arn" in checks
    early = session("K2", eid="early", t="2026-02-28T23:00:00Z")
    b = run([issue("K2", eid="i2"), early])
    assert origin_of(b, "K2")["problems"][0]["check"] == "activity_not_before_issuance"
    mixed = run([issue("K3", eid="i3"), session("K3", eid="m1"), session("K3", sess="other", eid="m2")])
    assert origin_of(mixed, "K3")["category"] == "CONFLICTED"
    assert mixed["groups"][0]["inconsistencies"]


def test_c4_out_of_profile_inputs(run):
    svc = event({"type": "AWSService", "invokedBy": "lambda.amazonaws.com"}, eid="svc")
    web = event({"type": "WebIdentityUser", "principalId": "x:y:z", "userName": "z"}, source="sts.amazonaws.com",
                name="AssumeRoleWithWebIdentity", eid="web",
                responseElements={"credentials": {"accessKeyId": "KW"}})
    v2 = dict(session("K1", eid="v2"), eventVersion="2.0")
    a = run([svc, web, v2, session("KW", eid="uses-web")])
    assert a["counts"]["events_by_identity_type"] == {"AWSService": 1, "AssumedRole": 1, "WebIdentityUser": 1}
    assert a["counts"]["out_of_scope_by_code"] == {"unsupported_major_version": 1}
    assert origin_of(a, "KW")["reason"] == "issuance_api_outside_profile"
    assert a["completeness"]["state"] == "complete"


def test_c5_prefixes_and_names_do_not_matter(run):
    def build(k1, k2, role):
        return [issue(k1, role=role, path="/p/q/", eid="i1"), issue(k2, role=role, path="/p/q/", eid="i2"),
                session(k1, role=role, path="/p/q/", eid="a"), session(k2, role=role, path="/p/q/", eid="b")]
    a = run(build("ASIAAAAA", "AKIABBBB", "r1"))
    b = run(build("zz-1", "zz-2", "totally-different"))
    shape = lambda x: (group_members(x), sorted(g["origin"]["category"] for g in x["groups"]))
    assert shape(a) == shape(b)


def test_d6_time_forms_ties_and_expiration(run):
    a = run([issue("K1", eid="i1"),
             session("K1", eid="u1", t="2026-03-01T05:31:00+05:30", creation="20260301T000000Z"),
             session("K1", eid="u2", t="2026-03-01T00:01:00Z")])
    evs = {e["event_id"]: e for e in a["events"]}
    assert evs["u1"]["event_time"] == "2026-03-01T00:01:00Z" == evs["u2"]["event_time"]
    assert evs["u1"]["fields"]["creation_date_utc"] == "2026-03-01T00:00:00Z"
    assert "expiration_unparsed_no_timezone" in evs["i1"]["notes"]
    assert a["counts"]["events_sharing_a_timestamp"] == 2
    assert origin_of(a, "K1")["category"] == "EXACT_KEY_JOIN"


def test_read_only_issuance_is_kept_and_key_reuse_across_accounts_flagged(run):
    i = issue("K1", eid="i1")
    i["readOnly"] = True
    a = run([i, session("K1", eid="u"), session("K1", acct=OTHER, eid="v")])
    assert origin_of(a, "K1") is not None
    assert len(a["groups"]) == 2
    assert a["notes"][0]["code"] == "key_seen_in_multiple_accounts"


def test_candidate_cap(run):
    recs = [issue(..., eid=f"i{n:03d}", sess="s") for n in range(8)]
    recs.append(event(assumed(ACCT, "", "reader", "s"), eid="blank", t="2026-03-01T01:00:00Z"))
    a = run(recs, limits=Limits(candidates=5))
    u = next(u for u in a["unresolved"] if u["subject"] == "blank")
    assert len(u["candidates"]) == 5 and u["candidates_truncated"]
