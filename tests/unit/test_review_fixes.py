"""Cases from the 2026-11-03 review (F1, F2, F3, F5). Each one failed on the reviewed code."""
import copy

import pytest

from p08_trace.report import explain

from conftest import assume_role, assumed, event, iam_user, origin_of, views_of

ACCT = "000123456789"
OTHER = "999988887777"


def session(key, sess="s", t="2026-03-01T00:01:00Z", acct=ACCT, eid=None, role="reader"):
    return event(assumed(acct, key, role, sess), t=t, eid=eid)


def user(name, pid, account=ACCT, arn_account=None, user_name=None):
    u = iam_user(account, name)
    u["principalId"] = pid
    u["arn"] = f"arn:aws:iam::{arn_account or account}:user/{name}"
    u["userName"] = user_name or name
    return u


def issue(caller, key, sess="s", t="2026-03-01T00:00:00Z", eid=None, acct=ACCT, **kw):
    return assume_role(caller, acct, "reader", sess, key, t=t, eid=eid, **kw)


def parent_of(a, view):
    return next(x["parent"] for x in a["issuance_actions"] if view in x["views"])


def test_f1_same_arn_two_principal_ids_are_two_principals(run):
    a = run([issue(user("bob", "AIDABOBOLD0000000001"), "K1", sess="s1", eid="i-old"),
             issue(user("bob", "AIDABOBNEW0000000002"), "K2", sess="s2", eid="i-new"),
             session("K1", sess="s1", eid="a1"), session("K2", sess="s2", eid="a2")])
    assert len(a["principals"]) == 2
    assert parent_of(a, "i-old")["id"] != parent_of(a, "i-new")["id"]
    assert sorted(p["recorded_principal_id"] for p in a["principals"]) == ["AIDABOBNEW0000000002",
                                                                           "AIDABOBOLD0000000001"]
    note = next(n for n in a["notes"] if n["code"] == "arn_used_by_several_principal_ids")
    assert note["arn"].endswith(":user/bob") and len(note["principals"]) == 2


def test_f1_rename_keeps_one_principal_with_both_names(run):
    a = run([issue(user("bob", "AIDABOBSAME000000001"), "K1", sess="s1", eid="i-before"),
             issue(user("robert", "AIDABOBSAME000000001"), "K2", sess="s2", eid="i-after", t="2026-03-01T00:10:00Z"),
             session("K1", sess="s1", eid="a1"), session("K2", sess="s2", eid="a2", t="2026-03-01T00:11:00Z")])
    assert len(a["principals"]) == 1
    p = a["principals"][0]
    assert p["arns"] == [f"arn:aws:iam::{ACCT}:user/bob", f"arn:aws:iam::{ACCT}:user/robert"]
    assert p["user_names"] == ["bob", "robert"] and p["events"] == ["i-after", "i-before"]
    assert parent_of(a, "i-before")["id"] == parent_of(a, "i-after")["id"] == p["principal_id"]
    link = next(x for x in a["links"] if x["kind"] == "parent" and x["to"] == a["issuance_actions"][0]["action_id"])
    assert {e["pointer"] for e in link["evidence"]} == {"/userIdentity/type", "/userIdentity/accountId",
                                                         "/userIdentity/principalId", "/userIdentity/arn"}


def test_f1_arn_without_principal_id_only_gives_candidates(run):
    known = [issue(user("bob", "AIDABOBOLD0000000001"), "K1", sess="s1", eid="i-old"),
             issue(user("bob", "AIDABOBNEW0000000002"), "K2", sess="s2", eid="i-new")]
    anon = user("bob", "x")
    del anon["principalId"]
    a = run(known + [issue(anon, "K3", sess="s3", eid="i-arn-only"), session("K3", sess="s3", eid="a3")])
    p = parent_of(a, "i-arn-only")
    assert p["kind"] is None and p["category"] == "CANDIDATE_ONLY" and p["reason"] == "principal_id_missing"
    assert sorted(p["candidates"]) == sorted(x["principal_id"] for x in a["principals"])
    assert not any(x["kind"] == "parent" and x["to"] == next(
        y["action_id"] for y in a["issuance_actions"] if "i-arn-only" in y["views"]) for x in a["links"])
    chain = next(g["chain"] for g in a["groups"] if g["access_key"] == "K3")
    assert chain["status"] == "incomplete" and chain["stops_because"] == "parent CANDIDATE_ONLY principal_id_missing"
    alone = run([issue(anon, "K3", sess="s3", eid="i-arn-only"), session("K3", sess="s3", eid="a3")])
    assert parent_of(alone, "i-arn-only")["category"] == "UNRESOLVED"
    assert alone["principals"] == []


@pytest.mark.parametrize("caller", [user("bob", "AIDABOB0000000000001", arn_account=OTHER),
                                    user("bob", "AIDABOB0000000000001", user_name="alice")])
def test_f1_contradicting_caller_identity_is_conflicted(run, caller):
    a = run([issue(caller, "K1", eid="i1"), session("K1", eid="a1")])
    p = parent_of(a, "i1")
    assert p["category"] == "CONFLICTED" and p["reason"] == "caller_identity_conflict"
    assert a["principals"] == []


def test_f1_owner_view_principal_must_match_caller(run):
    gina = user("gina", "AIDAGINA000000000001", account=OTHER)
    caller_view = issue(gina, "KX", eid="v-caller", shared="sh", recipient=OTHER)
    owner = issue({"type": "AWSAccount", "principalId": "AIDASOMEONEELSE00001", "accountId": OTHER}, "KX",
                  eid="v-owner", shared="sh")
    a = run([caller_view, owner, session("KX", eid="u")])
    assert parent_of(a, "v-caller")["reason"] == "caller_identity_conflict"


def cross_account_pair(first_id, second_id, **owner_changes):
    gina = user("gina", "AIDAGINA000000000001", account=OTHER)
    caller_view = issue(gina, "KX", eid=first_id, shared="sh", recipient=OTHER)
    owner = copy.deepcopy(caller_view)
    owner["eventID"] = second_id
    owner["userIdentity"] = {"type": "AWSAccount", "principalId": gina["principalId"], "accountId": OTHER}
    owner["recipientAccountId"] = ACCT
    for path, value in owner_changes.items():
        node = owner
        *parents, leaf = path.split("/")
        for p in parents:
            node = node[p]
        if value is ...:
            del node[leaf]
        else:
            node[leaf] = value
    return [caller_view, owner, session("KX", eid="u")]


@pytest.mark.parametrize("change", [
    {"responseElements/assumedRoleUser/assumedRoleId": "AROADIFFERENT0000001:s"},
    {"responseElements/credentials/expiration": "Mar 1, 2026, 12:30:00 AM"},
    {"responseElements/credentials/accessKeyId": "KX-OTHER"},
    {"responseElements/assumedRoleUser/arn": f"arn:aws:sts::{ACCT}:assumed-role/reader/other"},
    {"requestParameters/roleSessionName": "other"},
    {"eventTime": "2026-03-01T00:00:01Z"},
    {"errorCode": "AccessDenied"},
])
def test_f2_disagreeing_views_conflict_whatever_the_order(run, change):
    results = set()
    for first, second in (("a-caller", "b-owner"), ("b-caller", "a-owner")):
        recs = cross_account_pair(first, second, **change)
        for order in (recs, recs[::-1]):
            o = origin_of(run(order), "KX")
            results.add((o["category"], o["reason"]))
    assert results == {("CONFLICTED", "view_conflict")}


def test_f2_view_conflict_lists_the_disagreement(run):
    a = run(cross_account_pair("a", "b", **{"responseElements/assumedRoleUser/assumedRoleId": "AROAOTHER:s"}))
    rec = next(r for r in a["issuance_records"] if r["event_id"] == "a")
    assert rec["status"] == "view_conflict" and rec["views"] == ["a", "b"]
    assert [d["field"] for d in rec["disagreements"]] == ["assumed_role_id"]
    assert not a["issuance_actions"]


@pytest.mark.parametrize("change", [
    {"responseElements/credentials/accessKeyId": ...},
    {"responseElements/assumedRoleUser": ...},
    {"requestParameters/roleSessionName": ...},
])
def test_f2_missing_value_in_one_view_is_not_a_conflict(run, change):
    for first, second in (("a-caller", "b-owner"), ("b-caller", "a-owner")):
        a = run(cross_account_pair(first, second, **change))
        o = origin_of(a, "KX")
        assert o["category"] == "EXACT_KEY_JOIN"
        assert views_of(a, o["action_id"]) == sorted([first, second])


def test_f2_equal_expiration_written_two_ways_agrees(run):
    recs = cross_account_pair("a", "b", **{"responseElements/credentials/expiration": "2026-03-01T06:30:00+05:30"})
    recs[0]["responseElements"]["credentials"]["expiration"] = "2026-03-01T01:00:00Z"
    assert origin_of(run(recs), "KX")["category"] == "EXACT_KEY_JOIN"


def test_f2_corroboration_uses_every_view(run):
    for first, second in (("a-caller", "b-owner"), ("b-caller", "a-owner")):
        recs = cross_account_pair(first, second)
        del recs[0]["responseElements"]["assumedRoleUser"]
        recs[1]["responseElements"]["assumedRoleUser"]["assumedRoleId"] = "AROAOTHERROLE0000001:s"
        o = origin_of(run(recs), "KX")
        assert (o["category"], o["reason"]) == ("CONFLICTED", "context_conflict")
        assert any(p["check"] == "assumed_role_id==principal_id" for p in o["problems"])


def bob():
    return user("bob", "AIDABOB0000000000001")


@pytest.mark.parametrize("t_issue,t_act,category", [
    ("2026-03-01T12:00:00Z", "2026-03-01T12:00:00.500000Z", "EXACT_KEY_JOIN"),
    ("2026-03-01T12:00:00.500000Z", "2026-03-01T12:00:00Z", "CONFLICTED"),
    ("2026-03-01T12:00:00.5Z", "2026-03-01T12:00:00.500000000Z", "EXACT_KEY_JOIN"),
    ("2026-03-01T17:30:00+05:30", "2026-03-01T12:00:00Z", "EXACT_KEY_JOIN"),
    ("2026-03-01T17:30:00.000000001+05:30", "2026-03-01T12:00:00Z", "CONFLICTED"),
])
def test_f3_issuance_and_activity_are_compared_as_instants(run, t_issue, t_act, category):
    a = run([issue(bob(), "K1", t=t_issue, eid="i1"), session("K1", t=t_act, eid="u")])
    o = origin_of(a, "K1")
    assert o["category"] == category
    if category == "CONFLICTED":
        assert o["problems"][0]["check"] == "activity_not_before_issuance"


@pytest.mark.parametrize("t_act,category", [("2026-03-01T13:00:00Z", "EXACT_KEY_JOIN"),
                                            ("2026-03-01T13:00:00.000000001Z", "CONFLICTED"),
                                            ("2026-03-01T18:30:00+05:30", "EXACT_KEY_JOIN")])
def test_f3_expiration_boundary(run, t_act, category):
    i = issue(bob(), "K1", t="2026-03-01T12:00:00Z", eid="i1")
    i["responseElements"]["credentials"]["expiration"] = "2026-03-01T13:00:00Z"
    o = origin_of(run([i, session("K1", t=t_act, eid="u")]), "K1")
    assert o["category"] == category
    if category == "CONFLICTED":
        assert o["problems"][0]["check"] == "activity_not_after_expiration"


def test_f3_candidates_use_instants(run):
    after = issue(bob(), ..., t="2026-03-01T12:00:00.500Z", eid="late")
    before = issue(bob(), ..., t="2026-03-01T11:59:59.999Z", eid="early")
    a = run([after, before, session("K1", t="2026-03-01T12:00:00Z", eid="u")])
    o = origin_of(a, "K1")
    assert o["category"] == "CANDIDATE_ONLY"
    assert [views_of(a, c) for c in o["candidates"]] == [["early"]]
    issued = {u["subject"]: u for u in a["unresolved"] if u["kind"] == "issued_credential"}
    late = next(x["action_id"] for x in a["issuance_actions"] if x["views"] == ["late"])
    assert issued[late]["category"] == "UNRESOLVED"


def test_f3_window_first_last_and_group_span_use_instants(run):
    a = run([session("K1", t="2026-03-01T12:00:00.250Z", eid="late"),
             session("K1", t="2026-03-01T12:00:00Z", eid="early"),
             session("K1", t="2026-03-01T17:29:59.9+05:30", eid="earliest")])
    assert a["window"] == {**a["window"], "first_event_time": "2026-03-01T11:59:59.9Z",
                           "last_event_time": "2026-03-01T12:00:00.25Z"}
    g = a["groups"][0]
    assert (g["first_seen"], g["last_seen"]) == ("2026-03-01T11:59:59.9Z", "2026-03-01T12:00:00.25Z")


def test_f3_same_instant_written_two_ways_is_a_tie(run):
    a = run([session("K1", t="2026-03-01T12:00:00.5Z", eid="x"),
             session("K1", t="2026-03-01T13:00:00.500+01:00", eid="y")])
    assert a["counts"]["events_sharing_a_timestamp"] == 2


@pytest.mark.parametrize("bad", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_f5_event_time_outside_utc_range_is_rejected_not_a_crash(run, bad):
    a = run([session("K1", t=bad, eid="bad"), session("K1", eid="good")])
    assert a["counts"]["rejected_by_code"] == {"time_out_of_range": 1}
    assert a["completeness"]["state"] == "partial"
    assert [e["event_id"] for e in a["events"]] == ["good"]
    diag = next(d for d in a["diagnostics"] if d.get("code") == "time_out_of_range")
    assert diag["pointer"] == "/eventTime" and diag["position"] == {"pointer": "/Records/0"}


def test_f5_optional_times_outside_range_become_notes(run):
    s = session("K1", eid="u")
    s["userIdentity"]["sessionContext"]["attributes"]["creationDate"] = "9999-12-31T23:59:59-01:00"
    i = issue(bob(), "K1", eid="i1")
    i["responseElements"]["credentials"]["expiration"] = "0001-01-01T00:00:00+01:00"
    a = run([i, s])
    evs = {e["event_id"]: e for e in a["events"]}
    assert evs["u"]["notes"] == ["creation_date_out_of_range"]
    assert evs["i1"]["notes"] == ["expiration_out_of_range"]
    assert a["completeness"]["state"] == "complete"
    link = next(x for x in a["links"] if x["kind"] == "origin")
    assert "activity_within_expiration" in link["corroboration"]["unavailable"]


def test_explain_shows_view_disagreement_and_parent_candidates(run):
    a = run(cross_account_pair("a", "b", **{"responseElements/assumedRoleUser/assumedRoleId": "AROAOTHER:s"}))
    text = explain(a, "b")
    assert "status view_conflict" in text and "disagree on assumed_role_id" in text and "no issuance action" in text
    anon = user("bob", "x")
    del anon["principalId"]
    b = run([issue(user("bob", "AIDABOBOLD0000000001"), "K1", sess="s1", eid="i-old"),
             issue(anon, "K3", sess="s3", eid="i-arn-only"), session("K3", sess="s3", eid="a3")])
    text = explain(b, "i-arn-only")
    assert "CANDIDATE_ONLY (principal_id_missing)" in text and "AIDABOBOLD0000000001" in text
