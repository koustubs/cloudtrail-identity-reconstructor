import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import ROOT

SUITE = ROOT / "lab" / "scenarios" / "suite-v2.json"


def cli(*args, cwd=None, env=None):
    exe = Path(sys.executable).parent / ("p08-trace.exe" if os.name == "nt" else "p08-trace")
    cmd = [str(exe)] if exe.exists() else [sys.executable, "-m", "p08_trace"]
    return subprocess.run(cmd + list(args), capture_output=True, text=True, cwd=cwd, env=env)


@pytest.fixture(scope="session")
def evaluated(tmp_path_factory):
    out = tmp_path_factory.mktemp("eval") / "run"
    env = dict(os.environ, P08_SKIP_SCALE="1")
    proc = cli("evaluate", "--suite", str(SUITE), "--output", str(out), env=env)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return out


def remanifest(root):
    files = {}
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.name != "MANIFEST.json":
            files[p.relative_to(root).as_posix()] = {"sha256": hashlib.sha256(p.read_bytes()).hexdigest(),
                                                     "bytes": p.stat().st_size}
    (root / "MANIFEST.json").write_text(json.dumps({"files": files}))


def check(root, tmp_path, name="check.json"):
    proc = cli("check-evidence", "--evidence", str(root), "--output", str(tmp_path / name))
    report = json.loads((tmp_path / name).read_text()) if (tmp_path / name).exists() else None
    return proc.returncode, report


def failed_names(report):
    return " | ".join(f"{i['check']}: {i['reason']}" for i in report["items"] if not i["passed"])


def test_clean_run_passes(evaluated, tmp_path):
    code, report = check(evaluated, tmp_path)
    assert code == 0 and report["failed"] == 0 and report["checks"] > 100


def edit_json(path, fn):
    data = json.loads(path.read_text())
    fn(data)
    path.write_text(json.dumps(data))


def _origin_to_other_group(a):
    link = next(x for x in a["links"] if x["kind"] == "origin")
    other = next(g["group_id"] for g in a["groups"] if g["group_id"] != link["to"])
    link["to"] = other


def _wrong_pointer(a):
    link = next(x for x in a["links"] if x["kind"] == "origin")
    link["evidence"][0]["pointer"] = "/userIdentity/accessKeyId"


def _parent_uses_issued_key(a):
    link = next(x for x in a["links"] if x["kind"] == "parent" and x["from"].startswith("g-"))
    act = next(x for x in a["issuance_actions"] if x["action_id"] == link["to"])
    for e in link["evidence"]:
        if e["pointer"] == "/userIdentity/accessKeyId":
            e["pointer"] = "/responseElements/credentials/accessKeyId"
            e["value"] = act["issued_key"]


def _merge_groups(a):
    g1, g2 = a["groups"][0], a["groups"][1]
    g1["members"] = sorted(g1["members"] + g2["members"])
    a["groups"].remove(g2)
    for link in a["links"]:
        if link["to"] == g2["group_id"]:
            link["to"] = g1["group_id"]


def _list_twice(a):
    a["groups"][0]["members"].append(a["groups"][1]["members"][0])


def _conflict_as_member(a):
    if a["conflicts"]:
        a["groups"][0]["members"].append(a["conflicts"][0]["event_id"])


def _principal(a, **values):
    a["principals"][0].update(values)


def _forged_identity(a):
    _principal(a, account="999999999999", recorded_principal_id="AIDAFORGED00000000001")


def _principal_link(a):
    ids = {p["principal_id"] for p in a["principals"]}
    return next(x for x in a["links"] if x["kind"] == "parent" and x["from"] in ids), ids


def _parent_to_other_principal(a):
    link, ids = _principal_link(a)
    other = sorted(ids - {link["from"]})[0]
    link["from"] = other
    act = next(x for x in a["issuance_actions"] if x["action_id"] == link["to"])
    act["parent"]["id"] = other


def _parent_to_group(a):
    link, _ = _principal_link(a)
    g = a["groups"][0]
    link["from"] = g["group_id"]
    next(x for x in a["issuance_actions"] if x["action_id"] == link["to"])["parent"] = {"kind": "group",
                                                                                         "id": g["group_id"]}


def _merge_principals(a):
    by_arn = {}
    for p in a["principals"]:
        for arn in p["arns"]:
            by_arn.setdefault(arn, []).append(p)
    keep, drop = next(v for v in by_arn.values() if len(v) == 2)
    keep["events"] = sorted(keep["events"] + drop["events"])
    a["principals"].remove(drop)
    for x in a["links"]:
        if x["from"] == drop["principal_id"]:
            x["from"] = keep["principal_id"]
    for x in a["issuance_actions"]:
        if x["parent"].get("id") == drop["principal_id"]:
            x["parent"]["id"] = keep["principal_id"]
    for g in a["groups"]:
        g["chain"]["nodes"] = [keep["principal_id"] if n == drop["principal_id"] else n for n in g["chain"]["nodes"]]
    for c in a["chains"]:
        c["nodes"] = [keep["principal_id"] if n == drop["principal_id"] else n for n in c["nodes"]]


def _chain_start_moved(a):
    g = next(g for g in a["groups"] if g["chain"]["status"] == "complete")
    other = next(p["principal_id"] for p in a["principals"] if p["principal_id"] != g["chain"]["nodes"][0])
    for ch in (g["chain"], next(c for c in a["chains"] if c["group_id"] == g["group_id"])):
        ch["nodes"][0] = other


COMPLETE = "conditions/complete/analysis/analysis.json"
TAMPERS = {
    "principal account and id forged": (COMPLETE, _forged_identity, "principal"),
    "principal account forged": (COMPLETE, lambda a: _principal(a, account="999999999999"), "principal"),
    "principal id forged": (COMPLETE, lambda a: _principal(a, recorded_principal_id="AIDAFORGED00000000001"),
                            "principal"),
    "principal arn forged": (COMPLETE, lambda a: _principal(a, arns=["arn:aws:iam::999999999999:user/forged"]),
                             "principal"),
    "parent moved to another principal": (COMPLETE, _parent_to_other_principal, "principal"),
    "parent moved to a group": (COMPLETE, _parent_to_group, "parent group"),
    "two principal ids merged": (COMPLETE, _merge_principals, "principal"),
    "chain starts at another principal": (COMPLETE, _chain_start_moved, "chain"),
    "origin edge moved": ("conditions/complete/analysis/analysis.json", _origin_to_other_group, "cited field"),
    "pointer changed": ("conditions/shuffled-s202/analysis/analysis.json", _wrong_pointer, "cited field"),
    "parent cites issued key": ("conditions/complete/analysis/analysis.json", _parent_uses_issued_key, "caller"),
    "groups merged": ("conditions/loss-30-s101/analysis/analysis.json", _merge_groups, "metrics recompute"),
    "event listed in two groups": ("conditions/complete/analysis/analysis.json", _list_twice, "more than one group"),
    "conflicted event grouped": ("conditions/complete/analysis/analysis.json", _conflict_as_member, "conflicted"),
    "metric edited": ("conditions/loss-10-s303/metrics.json",
                      lambda m: m["pooled"]["origin_edges"].update(fp=m["pooled"]["origin_edges"]["fp"] + 1),
                      "metrics recompute"),
    "coverage value rounded up": ("conditions/drop-field/metrics.json",
                                  lambda m: m["pooled"]["coverage"]["visible_activity"].update(value=1.0),
                                  "visible_activity"),
}


@pytest.mark.parametrize("name", sorted(TAMPERS))
def test_semantic_tampering_fails_even_with_a_rewritten_manifest(evaluated, tmp_path, name):
    rel, fn, reason = TAMPERS[name]
    root = tmp_path / "run"
    shutil.copytree(evaluated, root)
    edit_json(root / rel, fn)
    remanifest(root)
    code, report = check(root, tmp_path)
    assert code == 1
    assert reason in failed_names(report)


def test_changed_input_byte(evaluated, tmp_path):
    root = tmp_path / "run"
    shutil.copytree(evaluated, root)
    target = next((root / "conditions" / "complete" / "inputs").glob("events-s2.json"))
    data = bytearray(target.read_bytes())
    data[data.index(b"nightly")] = ord("N")
    target.write_bytes(bytes(data))
    code, report = check(root, tmp_path)
    assert code == 1 and "every file matches its hash" in failed_names(report)
    remanifest(root)
    code, report = check(root, tmp_path, "again.json")
    assert code == 1 and "inputs match the perturbation manifest" in failed_names(report)


def test_missing_condition_and_missing_report(evaluated, tmp_path):
    root = tmp_path / "run"
    shutil.copytree(evaluated, root)
    shutil.rmtree(root / "conditions" / "loss-50-s202")
    (root / "conditions" / "complete" / "analysis" / "report.md").unlink()
    remanifest(root)
    code, report = check(root, tmp_path)
    names = failed_names(report)
    assert code == 1 and "condition inventory" in names and "complete/analysis/report.md present" in names


def test_expectations_cannot_be_swapped(evaluated, tmp_path):
    root = tmp_path / "run"
    shutil.copytree(evaluated, root)
    edit_json(root / "suite" / "expectations-v2.json",
              lambda e: e["complete"]["s2"].update(baseline_false_merge_pairs=0))
    remanifest(root)
    code, report = check(root, tmp_path)
    assert code == 1 and "pinned expectations" in failed_names(report)


def test_symlink_and_traversal(evaluated, tmp_path):
    root = tmp_path / "run"
    shutil.copytree(evaluated, root)
    (root / "conditions" / "complete" / "inputs" / "link.json").symlink_to("/etc/hostname")
    code, report = check(root, tmp_path)
    assert code == 1 and "symlink" in failed_names(report)
    (root / "conditions" / "complete" / "inputs" / "link.json").unlink()
    edit_json(root / "MANIFEST.json", lambda m: m["files"].update({"../outside.txt": {"sha256": "0" * 64, "bytes": 1}}))
    code, report = check(root, tmp_path, "again.json")
    assert code == 1 and "manifest paths are safe" in failed_names(report)


def test_all_ok_flag_is_not_trusted(evaluated, tmp_path):
    root = tmp_path / "run"
    shutil.copytree(evaluated, root)
    edit_json(root / "conditions" / "complete" / "metrics.json",
              lambda m: m["pooled"]["grouping"]["main"].update(false_merge_pairs=3))
    edit_json(root / "run.json", lambda r: r.update(all_assertions_passed=True))
    remanifest(root)
    code, report = check(root, tmp_path)
    assert code == 1


def test_required_contract(evaluated, tmp_path):
    other = tmp_path / "other-contract.json"
    other.write_text("{}")
    proc = cli("check-evidence", "--evidence", str(evaluated), "--output", str(tmp_path / "c.json"),
               "--contract", str(other))
    assert proc.returncode == 1


def test_installed_cli_outside_the_repo_offline(tmp_path):
    """Run the installed CLI from a folder with spaces, outside the source tree, with sockets blocked."""
    work = tmp_path / "work dir"
    work.mkdir()
    guard = tmp_path / "guard"
    guard.mkdir()
    (guard / "sitecustomize.py").write_text(
        "import socket\n"
        "def _blocked(*a, **k):\n"
        "    raise OSError('network blocked by test')\n"
        "socket.socket.connect = _blocked\n"
        "socket.create_connection = _blocked\n")
    env = dict(os.environ, PYTHONPATH=str(guard))
    hw = ROOT / "tests" / "fixtures" / "handwritten"
    shutil.copy(hw / "activity.jsonl", work / "a b.jsonl")
    proc = cli("generate", "--scenario", str(ROOT / "lab" / "scenarios" / "s4-role-chain.json"), "--seed", "101",
               "--output", "corpus 101", cwd=work, env=env)
    assert proc.returncode == 0, proc.stderr
    assert sorted(p.name for p in (work / "corpus 101").iterdir()) == ["inputs", "truth"]
    proc = cli("analyse", "--input", "corpus 101/inputs/events.json.gz", "--input", "a b.jsonl",
               "--output", "analysis 101", cwd=work, env=env)
    assert proc.returncode == 0, proc.stderr
    a = json.loads((work / "analysis 101" / "analysis.json").read_text())
    assert a["counts"]["two_hop_chains"] == 1 and a["completeness"]["state"] == "complete"
    assert a["tool"]["version"] == "0.2.0"
    assert not any("truth" in i["alias"] for i in a["inputs"])
    where = subprocess.run([sys.executable, "-c", "import p08_trace; print(p08_trace.__file__)"], cwd=work,
                           capture_output=True, text=True, env=env).stdout
    assert "site-packages" in where and str(ROOT / "src") not in where


@pytest.mark.parametrize("bad", ["0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00"])
def test_installed_cli_rejects_times_outside_utc_range(tmp_path, bad):
    hw = ROOT / "tests" / "fixtures" / "handwritten"
    good = json.loads((hw / "activity.jsonl").read_text().splitlines()[0])
    broken = dict(good, eventID="out-of-range", eventTime=bad)
    path = tmp_path / "in.jsonl"
    path.write_text(json.dumps(broken) + "\n" + json.dumps(good) + "\n")
    proc = cli("analyse", "--input", str(path), "--output", str(tmp_path / "out"))
    assert proc.returncode == 0 and "Traceback" not in proc.stderr
    a = json.loads((tmp_path / "out" / "analysis.json").read_text())
    assert a["completeness"]["state"] == "partial"
    assert a["counts"]["rejected_by_code"] == {"time_out_of_range": 1}
    assert [e["event_id"] for e in a["events"]] == [good["eventID"]]
    assert (tmp_path / "out" / "report.md").is_file()
