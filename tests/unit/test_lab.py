import ast
import json
from pathlib import Path

import pytest

from p08_lab.ledger import LedgerError, load_ledger, validate
from p08_lab.metrics import Mapper, pair_counts, score
from p08_lab.perturb import encode, layout_shuffled, loss
from p08_lab.render import render_suite

from conftest import ROOT

LEDGERS = sorted((ROOT / "lab" / "scenarios").glob("s[0-9]-*.json"))


def test_pair_counts_known_values():
    true = {1: "a", 2: "a", 3: "a", 4: "b", 5: "b"}
    perfect = pair_counts(dict(true), true)
    assert (perfect["correct_pairs"], perfect["false_merge_pairs"], perfect["false_split_pairs"]) == (4, 0, 0)
    merged = pair_counts({k: "x" for k in true}, true)
    assert (merged["correct_pairs"], merged["false_merge_pairs"], merged["precision"]) == (4, 6, 0.4)
    split = pair_counts({1: "p", 2: "q", 3: None, 4: "r", 5: "r"}, true)
    assert (split["false_split_pairs"], split["coverage"], split["grouped_items"]) == (3, 0.8, 4)
    assert pair_counts({}, {})["precision"] == "not_applicable"


def test_ledgers_validate_and_bad_ledgers_fail():
    for p in LEDGERS:
        load_ledger(p)
    led = json.loads(LEDGERS[0].read_text())
    led["credentials"]["c1"]["issued_by"] = "a1"
    with pytest.raises(LedgerError):
        validate(led)


def test_render_is_deterministic_and_carries_no_answers():
    ledgers = [load_ledger(p) for p in LEDGERS]
    r1, t1 = render_suite(ledgers, 101)
    r2, t2 = render_suite(ledgers, 101)
    assert [x["record"] for x in r1] == [x["record"] for x in r2] and t1 == t2
    r3, _ = render_suite(ledgers, 202)
    assert r1[0]["record"]["eventID"] != r3[0]["record"]["eventID"]
    text = json.dumps([x["record"] for x in r1])
    for value in ('"c1"', '"i1"', '"a1"', '"s1"'):
        assert value not in text
    keys, stack = set(), [x["record"] for x in r1]
    while stack:
        node = stack.pop()
        if isinstance(node, dict):
            keys |= set(node)
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)
    assert not keys & {"logical", "scenario", "uses", "issued_by", "truth", "trueSessionId", "parentSessionId",
                       "ledger", "view", "conflict_copy"}
    assert all(len(rec["record"]["userIdentity"].get("accountId", "000000000000")) == 12 for rec in r1)
    assert any(rec["record"]["userIdentity"].get("accountId", "").startswith("00") for rec in r1)


def test_perturbations_are_recorded():
    ledgers = [load_ledger(p) for p in LEDGERS]
    records, _ = render_suite(ledgers, 101)
    kept, removed = loss(records, 0.3, 101)
    assert removed and all(r["record"]["eventID"] not in {x["event_id"] for x in removed} for r in kept)
    assert loss(records, 0.3, 101)[1] == removed
    files = layout_shuffled(records, 101)
    assert sum(len(v) for v in files.values()) == len(records)
    assert encode("x.json.gz", files["part-1.json.gz"])[:2] == b"\x1f\x8b"


def test_mixed_group_links_count_as_false_positives():
    ledgers = [load_ledger(p) for p in LEDGERS if "s2" in p.name]
    records, truth = render_suite(ledgers, 101)
    ids = {r["logical"]: r["record"]["eventID"] for r in records}
    analysis = {
        "groups": [{"group_id": "g-bad", "members": sorted([ids["a1"], ids["b1"]]),
                    "origin": {"category": "EXACT_KEY_JOIN", "reason": None, "action_id": "i-x"},
                    "chain": {"status": "incomplete", "hops": 0, "nodes": ["g-bad"]}}],
        "issuance_actions": [{"action_id": "i-x", "views": [ids["i1"]], "parent": {"kind": None}}],
        "principals": [], "unresolved": [], "issuance_records": [], "conflicts": [], "events": [],
        "links": [{"kind": "origin", "from": "i-x", "to": "g-bad", "evidence": []}],
    }
    m = score(analysis, truth, {"removed": [], "field_changes": []})
    s = m["scenarios"]["s2"]
    assert s["origin_edges"]["fp"] == 1 and s["origin_edges"]["tp"] == 0
    assert s["grouping"]["main"]["false_merge_pairs"] == 1
    assert Mapper(analysis, truth).group_cred["g-bad"] == "mixed"


def _imports(package):
    found = set()
    for path in (ROOT / "src" / package).rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.Import):
                found |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                found.add(("." * node.level) + (node.module or ""))
    return found


def test_import_boundaries():
    check = _imports("p08_check")
    assert not any(m.startswith(("p08_trace", "p08_lab")) for m in check)
    lab = _imports("p08_lab")
    assert {m for m in lab if m.startswith("p08_trace")} == {"p08_trace.fsutil"}
    trace = _imports("p08_trace")
    assert {m for m in trace if m.startswith("p08_")} <= {"p08_lab.render", "p08_lab.evaluate", "p08_check.check"}
    for pkg in ("p08_trace", "p08_lab", "p08_check"):
        mods = _imports(pkg)
        assert not mods & {"socket", "ssl", "http", "http.client", "urllib", "urllib.request", "requests"}


def test_analyser_rules_never_read_lab_or_truth_files():
    rules = (ROOT / "src" / "p08_trace" / "rules.py").read_text() + (ROOT / "src" / "p08_trace" / "acquire.py").read_text()
    for word in ("truth", "ledger", "expectations", "listdir", "glob", "walk("):
        assert word not in rules
