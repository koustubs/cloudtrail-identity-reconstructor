import json
import os
import subprocess
import sys

from p08_trace.cli import main
from p08_trace.report import explain, md, mermaid_label, render_markdown

from conftest import ROOT, assume_role, assumed, event, iam_user

HW = ROOT / "tests" / "fixtures" / "handwritten"


def test_escaping():
    assert md("a|b`c<script>&") == "a\\|b\\`c&lt;script&gt;&amp;"
    label = mermaid_label('x"]; click n0 call alert(1) %%')
    assert '"' not in label and "]" not in label and ";" in label and "(" not in label
    assert mermaid_label("arn:aws:iam::000011112222:role/a") == "arn:aws:iam::000011112222:role/a"


def test_markdown_treats_event_text_as_data(run):
    nasty = "evil`|<img src=x onerror=alert(1)>\n# heading"
    user = iam_user("000011112222", "u")
    a = run([assume_role(user, "000011112222", "r", nasty.replace("/", ""), "K1", eid="i1"),
             event(assumed("000011112222", "K1", "r", nasty.replace("/", "")), eid="e1",
                   t="2026-03-01T00:05:00Z")])
    text = render_markdown(a)
    assert "<img" not in text and "\n# heading" not in text


def test_handwritten_fixture_matches_hand_expectations(run):
    expected = json.loads((HW / "expected.json").read_text())
    a = run(*(HW / name for name in expected["inputs"]))
    assert a["completeness"]["state"] == expected["completeness"]
    for key, value in expected["counts"].items():
        assert a["counts"][key] == value, key
    groups = {f"{g['account']} {g['access_key']}": g for g in a["groups"]}
    actions = {x["action_id"]: x for x in a["issuance_actions"]}
    principals = {p["principal_id"]: p for p in a["principals"]}
    assert {k: g["members"] for k, g in groups.items()} == {k: sorted(v) for k, v in expected["groups"].items()}
    for key, views in expected["origins"].items():
        assert actions[groups[key]["origin"]["action_id"]]["views"] == views
    for act in actions.values():
        assert principals[act["parent"]["id"]]["arns"] == [expected["parents"][act["views"][0]]]
    for eid, want in expected["ungrouped"].items():
        u = next(u for u in a["unresolved"] if u["subject"] == eid)
        assert u["category"] == want["category"]
        assert sorted(actions[c]["views"] for c in u["candidates"]) == want["candidate_views"]
    assert {o["event_id"]: o["status"] for o in a["issuance_records"]} == expected["issuance_status"]
    evs = {e["event_id"]: e for e in a["events"]}
    for eid, t in expected["event_times"].items():
        assert evs[eid]["event_time"] == t
    for eid, t in expected["creation_dates"].items():
        assert evs[eid]["fields"]["creation_date_utc"] == t
    assert "hw-a1" in explain(a, "hw-a1") and "R1" in explain(a, "hw-a1")
    assert "candidates only" in explain(a, "hw-c1")
    assert explain(a, "missing") is None


def test_cli_contract(tmp_path, capsys):
    out = tmp_path / "out dir"
    args = ["analyse", "--input", str(HW / "activity.jsonl"), "--input", str(HW / "more-records.json"),
            "--output", str(out)]
    assert main(args) == 0
    assert (out / "analysis.json").is_file() and (out / "report.md").is_file()
    assert main(args) == 2
    assert main(["explain", "--analysis", str(out), "--event", "hw-b2"]) == 0
    assert "R2" in capsys.readouterr().out
    assert main(["explain", "--analysis", str(out), "--event", "nope"]) == 2
    bad = tmp_path / "bad.json"
    bad.write_text('{"Records": [')
    assert main(["analyse", "--input", str(bad), "--output", str(tmp_path / "o2")]) == 2
    state = json.loads((tmp_path / "o2" / "analysis.json").read_text())["completeness"]["state"]
    assert state == "incomplete"
    assert main(["analyse", "--input", str(bad), "--output", str(tmp_path / "missing" / "o3")]) == 2
    assert not list(tmp_path.glob(".o2.*"))


def test_singleton_options_rejected():
    proc = subprocess.run([sys.executable, "-m", "p08_trace", "analyse", "--input", "a", "--output", "x",
                           "--output", "y"], capture_output=True, text=True, cwd=ROOT,
                          env=dict(os.environ, PYTHONPATH=str(ROOT / "src")))
    assert proc.returncode == 2 and "more than once" in proc.stderr
