import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

from p08_trace.fsutil import FreshDir, OutputError, resolve, write_json

from .ledger import LedgerError, load_ledger
from .metrics import METRICS_VERSION, logical_view, ratio, score
from .perturb import (SAMPLING, drop_fields, drop_logical, layout_complete, layout_duplicated, layout_shuffled,
                      loss, write_inputs)
from .render import render_suite
from .robustness import build_file, check_case, expand_cases
from .scale import scale_ledger


class SuiteError(Exception):
    pass


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def condition_ids(suite):
    ids = []
    for c in suite["conditions"]:
        kind = c["type"]
        if kind in ("complete", "drop-issuance", "drop-field"):
            ids.append(kind)
        elif kind == "loss":
            ids += [f"loss-{round(r * 100)}-s{s}" for r in c["rates"] for s in c["seeds"]]
        else:
            ids += [f"{kind}-s{s}" for s in c["seeds"]]
    return ids


def load_suite(path):
    path = resolve(path)
    try:
        suite = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise SuiteError(f"cannot read suite {path}: {exc}") from None
    base = path.parent
    files = {"suite": path, "contract": base / suite["contract"], "expectations": base / suite["expectations"],
             "robustness": base / suite["robustness"], "scale": base / suite["scale"]["spec"]}
    files.update({f"ledger:{name}": base / name for name in suite["scenarios"]})
    for key, p in files.items():
        if not p.is_file():
            raise SuiteError(f"{key} file {p} not found")
    contract = json.loads(files["contract"].read_text(encoding="utf-8"))
    pinned = contract["pinned_sha256"]
    for key, p in files.items():
        if key == "contract":
            continue
        if pinned.get(key) != sha256_file(p):
            raise SuiteError(f"{key} ({p.name}) does not match contract {contract['contract']}")
    if contract["conditions"] != condition_ids(suite):
        raise SuiteError("suite conditions do not match the contract")
    try:
        ledgers = [load_ledger(files[f"ledger:{n}"]) for n in suite["scenarios"]]
    except LedgerError as exc:
        raise SuiteError(str(exc)) from None
    return {"suite": suite, "files": files, "contract": contract, "ledgers": ledgers,
            "expectations": json.loads(files["expectations"].read_text(encoding="utf-8")),
            "robustness": json.loads(files["robustness"].read_text(encoding="utf-8")),
            "scale": json.loads(files["scale"].read_text(encoding="utf-8"))}


def run_analyse(inputs, out_dir, cwd):
    cmd = [sys.executable, "-m", "p08_trace", "analyse"]
    for p in inputs:
        cmd += ["--input", str(p)]
    cmd += ["--output", str(out_dir)]
    start = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd)
    seconds = round(time.perf_counter() - start, 3)
    analysis = None
    if (out_dir / "analysis.json").is_file():
        analysis = json.loads((out_dir / "analysis.json").read_text(encoding="utf-8"))
    shown = ["p08-trace", "analyse"] + [x for p in inputs for x in ("--input", os.path.relpath(p, cwd))] + \
            ["--output", os.path.relpath(out_dir, cwd)]
    return {"command": shown, "exit_code": proc.returncode, "seconds": seconds,
            "stdout": proc.stdout.strip()[-500:], "stderr": proc.stderr.strip()[-2000:]}, analysis


def canonical_relationships(a):
    views = {x["action_id"]: x["views"] for x in a["issuance_actions"]}
    return {
        "groups": sorted([g["account"], g["access_key"], g["members"]] for g in a["groups"]),
        "origins": sorted([g["group_id"], g["origin"]["category"], g["origin"]["reason"] or "",
                           views.get(g["origin"].get("action_id"), []), sorted(g["origin"].get("candidates", []))]
                          for g in a["groups"]),
        "parents": sorted([x["action_id"], x["parent"].get("kind") or "", x["parent"].get("id") or "",
                           x["parent"].get("reason") or ""] for x in a["issuance_actions"]),
        "unresolved": sorted([u["kind"], u["subject"], u["category"], u["reason"], sorted(u.get("candidates", []))]
                             for u in a["unresolved"]),
        "conflicts": sorted(c["event_id"] for c in a["conflicts"]),
        "unique_events": a["counts"]["unique_events"],
    }


class Assertions:
    def __init__(self):
        self.items = []

    def add(self, cid, check, passed, detail=None, scenario=None):
        self.items.append({"condition": cid, "scenario": scenario, "check": check, "passed": bool(passed),
                           "detail": detail})

    def expectations(self, cid, exp, lv, analysis, metrics):
        for s, e in exp.items():
            if s == "removed":
                continue
            got = lv.get(s, {})
            if "groups" in e:
                want = {k: sorted(v) for k, v in e["groups"].items()}
                self.add(cid, "groups", got.get("groups") == want, {"expected": want, "got": got.get("groups")}, s)
            for lid, u in e.get("ungrouped", {}).items():
                g = got.get("ungrouped", {}).get(lid, {})
                ok = g.get("category") == u["category"] and g.get("candidates") == sorted(u["candidates"])
                self.add(cid, f"ungrouped {lid}", ok, {"expected": u, "got": g}, s)
            for cred, o in e.get("origins", {}).items():
                g = got.get("origins", {}).get(cred, {})
                ok = all((sorted(v) if k == "candidates" else v) == g.get(k) for k, v in o.items())
                self.add(cid, f"origin {cred}", ok, {"expected": o, "got": g}, s)
            for iss, p in e.get("parents", {}).items():
                g = got.get("parents", {}).get(iss)
                self.add(cid, f"parent {iss}", g == p, {"expected": p, "got": g}, s)
            for cred, c in e.get("chains", {}).items():
                g = got.get("chains", {}).get(cred, {})
                ok = all(g.get(k) == v for k, v in c.items())
                self.add(cid, f"chain {cred}", ok, {"expected": c, "got": g}, s)
            if "principals" in e:
                self.add(cid, "principals", got.get("principals") == e["principals"],
                         {"expected": e["principals"], "got": got.get("principals")}, s)
            for key in ("failed_issuance", "conflicted_events"):
                if key in e:
                    self.add(cid, key, got.get(key) == sorted(e[key]), {"expected": e[key], "got": got.get(key)}, s)
            if "duplicate_occurrences_at_least" in e:
                n = analysis["counts"]["duplicate_occurrences"]
                self.add(cid, "duplicate occurrences", n >= e["duplicate_occurrences_at_least"], {"got": n}, s)
            if "baseline_false_merge_pairs" in e:
                n = metrics["scenarios"][s]["grouping"]["baseline"]["false_merge_pairs"]
                self.add(cid, "baseline false merge pairs", n == e["baseline_false_merge_pairs"],
                         {"expected": e["baseline_false_merge_pairs"], "got": n}, s)


def build_condition(spec, cid, base_records, ledgers, render_seed):
    kind = spec["type"]
    seed = int(cid.rsplit("-s", 1)[1]) if "-s" in cid else None
    manifest = {"condition": cid, "type": kind, "seed": seed, "render_seed": render_seed, "removed": [],
                "field_changes": [], "duplicates": []}
    records, truth = base_records, None
    if kind == "complete":
        files = layout_complete(records)
    elif kind == "shuffled":
        files = layout_shuffled(records, seed, spec.get("files", 3))
    elif kind == "duplicated":
        files, dups, repeated = layout_duplicated(records, seed, spec["fraction"])
        manifest.update(duplicates=dups, repeated_file=repeated, fraction=spec["fraction"])
    elif kind == "loss":
        rate = int(cid.split("-")[1]) / 100
        records, removed = loss(records, rate, seed)
        manifest.update(rate=rate, removed=removed, sampling=SAMPLING)
        files = layout_complete(records)
    elif kind == "drop-issuance":
        records, removed = drop_logical(records, spec["targets"])
        manifest.update(removed=removed, targets=spec["targets"])
        files = layout_complete(records)
    elif kind == "drop-field":
        records, changes = drop_fields(records, spec["targets"])
        manifest.update(field_changes=changes, targets=spec["targets"])
        files = layout_complete(records)
    elif kind == "relabel":
        records, truth = render_suite(ledgers, seed, style="alternate")
        manifest.update(render_seed=seed, style="alternate")
        files = layout_complete(records)
    else:
        raise SuiteError(f"unknown condition type {kind}")
    return files, manifest, truth


def _summary_row(cid, m, run):
    p = m["pooled"]
    g, b = p["grouping"]["main"], p["grouping"]["baseline"]
    o, c = p["origin_edges"], p["coverage"]
    return (f"| {cid} | {run['exit_code']} | {p['removed']['issuance']}/{p['removed']['activity']} | "
            f"{g['precision']} | {g['recall']} | {g['coverage']} | {g['false_merge_pairs']} | "
            f"{b['precision']} | {b['recall']} | {b['false_merge_pairs']} | {o['tp']}/{o['fp']}/{o['fn']} | "
            f"{c['visible_activity']['value']} | {c['observable_recovery']['value']} | "
            f"{c['full_chain_observable']['value']} |")


def run_suite(loaded, tmp, include_scale=True):
    suite, expectations = loaded["suite"], loaded["expectations"]
    suite_dir = tmp / "suite"
    suite_dir.mkdir()
    for key, p in loaded["files"].items():
        shutil.copyfile(p, suite_dir / p.name)
    render_seed = suite["render_seed"]
    base_records, base_truth = render_suite(loaded["ledgers"], render_seed)
    asserts = Assertions()
    summary, analyses, logical = {}, {}, {}
    ids = iter(condition_ids(suite))
    specs = []
    for spec in suite["conditions"]:
        n = 1
        if spec["type"] == "loss":
            n = len(spec["rates"]) * len(spec["seeds"])
        elif spec["type"] in ("shuffled", "duplicated", "relabel"):
            n = len(spec["seeds"])
        specs += [(next(ids), spec) for _ in range(n)]
    for cid, spec in specs:
        cdir = tmp / "conditions" / cid
        (cdir / "inputs").mkdir(parents=True)
        (cdir / "truth").mkdir()
        files, manifest, truth = build_condition(spec, cid, base_records, loaded["ledgers"], render_seed)
        truth = truth or base_truth
        manifest["files"] = write_inputs(cdir / "inputs", files)
        write_json(cdir / "truth" / "manifest.json", manifest)
        write_json(cdir / "truth" / "truth.json", truth)
        run, analysis = run_analyse([cdir / "inputs" / n for n in sorted(files)], cdir / "analysis", tmp)
        write_json(cdir / "run.json", run)
        if analysis is None:
            asserts.add(cid, "analysis written", False, run)
            continue
        metrics = score(analysis, truth, manifest)
        write_json(cdir / "metrics.json", metrics)
        summary[cid] = {"run": run, "pooled": metrics["pooled"],
                        "per_scenario": metrics["scenarios"],
                        "completeness": analysis["completeness"]["state"],
                        "duplicate_occurrences": analysis["counts"]["duplicate_occurrences"]}
        analyses[cid] = analysis
        logical[cid] = logical_view(analysis, truth)
        asserts.add(cid, "exit code 0", run["exit_code"] == 0, run["stderr"] or None)
        if cid in ("complete", "drop-issuance", "drop-field"):
            asserts.expectations(cid, expectations[cid], logical[cid], analysis, metrics)

    inv = expectations["invariance"]
    ref = canonical_relationships(analyses["complete"])
    for cid in analyses:
        kind = cid.rsplit("-s", 1)[0]
        if kind in inv["same_relationships_as_complete"]:
            asserts.add(cid, "same relationships as complete", canonical_relationships(analyses[cid]) == ref)
        if kind in inv["same_logical_results_as_complete"]:
            asserts.add(cid, "same logical results as complete", logical[cid] == logical["complete"])
        if kind == "duplicated" and inv.get("duplicated_has_more_duplicate_occurrences"):
            asserts.add(cid, "duplicate occurrences increased",
                        analyses[cid]["counts"]["duplicate_occurrences"]
                        > analyses["complete"]["counts"]["duplicate_occurrences"])
            asserts.add(cid, "unique events unchanged",
                        analyses[cid]["counts"]["unique_events"] == analyses["complete"]["counts"]["unique_events"])
    pooled = summary["complete"]["pooled"]
    want = expectations["precision"]["complete"]
    asserts.add("complete", "origin false positives", pooled["origin_edges"]["fp"] == want["origin_false_positives"])
    asserts.add("complete", "parent false positives", pooled["parent_edges"]["fp"] == want["parent_false_positives"])
    asserts.add("complete", "grouping false merges",
                pooled["grouping"]["main"]["false_merge_pairs"] == want["grouping_false_merge_pairs"])

    robust = {}
    for case in expand_cases(loaded["robustness"]):
        rdir = tmp / "robustness" / case["id"]
        (rdir / "inputs").mkdir(parents=True)
        names = []
        for f in case["files"]:
            (rdir / "inputs" / f["name"]).write_bytes(build_file(f, loaded["robustness"]["templates"]))
            names.append(f["name"])
        run, analysis = run_analyse([rdir / "inputs" / n for n in names], rdir / "analysis", tmp)
        write_json(rdir / "run.json", run)
        write_json(rdir / "expected.json", case["expect"])
        fails = check_case(case["expect"], run["exit_code"], analysis)
        asserts.add(f"robustness/{case['id']}", "expected outcome", not fails, fails or None)
        robust[case["id"]] = {"exit_code": run["exit_code"], "passed": not fails,
                              "state": analysis["completeness"]["state"] if analysis else None}

    scale = run_scale(loaded["scale"], tmp) if include_scale else {"skipped": True}
    passed = all(a["passed"] for a in asserts.items)
    write_json(tmp / "assertions.json", {"total": len(asserts.items),
                                         "failed": sum(not a["passed"] for a in asserts.items),
                                         "items": asserts.items})
    write_json(tmp / "metrics.json", {"metrics_version": METRICS_VERSION, "conditions": summary,
                                      "robustness": robust, "scale": scale})
    info = build_info_of_cli()
    run_info = {
        "suite": suite["suite"], "contract": loaded["contract"]["contract"],
        "suite_file": loaded["files"]["suite"].name, "contract_file": loaded["files"]["contract"].name,
        "contract_sha256": sha256_file(loaded["files"]["contract"]),
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "tool": info, "python": sys.version.split()[0], "platform": platform.platform(),
        "machine": platform.machine(), "conditions": list(summary), "robustness_cases": list(robust),
        "data_origin": "controlled synthetic CloudTrail-shaped records rendered from the ledgers; not AWS output",
        "all_assertions_passed": passed,
    }
    write_json(tmp / "run.json", run_info)
    (tmp / "summary.md").write_text(_summary_md(run_info, summary, robust, scale, asserts), encoding="utf-8",
                                    newline="\n")
    write_manifest(tmp)
    return run_info


def build_info_of_cli():
    proc = subprocess.run([sys.executable, "-c", "import json; from p08_trace.analyse import build_info; "
                           "from p08_trace import __version__; print(json.dumps({**build_info(), 'version': __version__}))"],
                          capture_output=True, text=True)
    try:
        return json.loads(proc.stdout)
    except ValueError:
        return {"source_commit": None}


def run_scale(spec, tmp):
    work = tmp / ".scale-work"
    work.mkdir()
    try:
        led = scale_ledger(spec)
        records, truth = render_suite([led], spec["seed"])
        chunks = {f"scale-{i}.json.gz": records[i::spec["files"]] for i in range(spec["files"])}
        files = write_inputs(work, chunks)
        inputs = [work / n for n in sorted(chunks)]
        out = work / "analysis"
        wrapper = ("import resource, subprocess, sys, time; t = time.perf_counter(); "
                   "r = subprocess.run(sys.argv[1:]); "
                   "print(r.returncode, round(time.perf_counter() - t, 3), "
                   "resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)")
        cmd = [sys.executable, "-m", "p08_trace", "analyse", *[x for p in inputs for x in ("--input", str(p))],
               "--output", str(out)]
        measured = {}
        try:
            proc = subprocess.run([sys.executable, "-c", wrapper, *cmd], capture_output=True, text=True)
            code, seconds, rss = proc.stdout.split()[-3:]
            measured = {"exit_code": int(code), "wall_seconds": float(seconds), "peak_rss_kib": int(rss),
                        "rss_method": "ru_maxrss of the analyse child process, Linux reports KiB"}
        except (ValueError, OSError):
            start = time.perf_counter()
            proc = subprocess.run(cmd, capture_output=True, text=True)
            measured = {"exit_code": proc.returncode, "wall_seconds": round(time.perf_counter() - start, 3),
                        "peak_rss_kib": None, "rss_method": "not available on this platform"}
        trace = subprocess.run([sys.executable, "-c",
                                "import sys, tracemalloc; tracemalloc.start(); "
                                "from p08_trace.analyse import analyse; analyse(sys.argv[1:]); "
                                "print(tracemalloc.get_traced_memory()[1])", *map(str, inputs)],
                               capture_output=True, text=True)
        analysis = json.loads((out / "analysis.json").read_text(encoding="utf-8"))
        metrics = score(analysis, truth, {"removed": [], "field_changes": []})
        return {"spec": spec, "retained": False,
                "note": "inputs and analysis are regenerated deterministically from the spec and seed, not kept",
                "records": len(records), "input_files": files,
                "input_bytes": sum((work / n).stat().st_size for n in chunks),
                "decompressed_bytes": sum(len(json.dumps({"Records": [r["record"] for r in v]},
                                                         separators=(",", ":")).encode()) for v in chunks.values()),
                "unique_events": analysis["counts"]["unique_events"],
                "credential_groups": analysis["counts"]["credential_groups"],
                "completeness": analysis["completeness"]["state"],
                **measured,
                "python_peak_traced_bytes": int(trace.stdout.strip()) if trace.stdout.strip().isdigit() else None,
                "traced_method": "tracemalloc peak in a separate in-process run; Python allocations only, not RSS",
                "pooled": metrics["pooled"]}
    finally:
        shutil.rmtree(work, ignore_errors=True)


def write_manifest(root):
    entries = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            rel = p.relative_to(root).as_posix()
            entries[rel] = {"sha256": sha256_file(p), "bytes": p.stat().st_size}
    write_json(root / "MANIFEST.json", {"files": entries})


def _summary_md(info, summary, robust, scale, asserts):
    lines = [f"# Evaluation run, {info['suite']}", "",
             f"Data: {info['data_origin']}.", "",
             f"Tool commit `{info['tool'].get('source_commit')}`, dirty={info['tool'].get('dirty')}, "
             f"Python {info['python']} on {info['platform']}.", "",
             f"Assertions: {sum(a['passed'] for a in asserts.items)} of {len(asserts.items)} passed.", "",
             "Pooled over all six scenarios. Grouping numbers are pairwise. Origin edges are tp/fp/fn over edges whose "
             "endpoints both survived. Coverage values are fractions of retained AssumedRole events.", "",
             "| condition | exit | removed iss/act | main P | main R | main cov | main false merges | base P | base R "
             "| base false merges | origin tp/fp/fn | visible cov | observable rec | full chain obs |",
             "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |"]
    lines += [_summary_row(cid, {"pooled": s["pooled"]}, s["run"]) for cid, s in summary.items()]
    lines += ["", "## Robustness cases", "", "| case | exit | state | passed |", "| --- | --- | --- | --- |"]
    lines += [f"| {k} | {v['exit_code']} | {v['state']} | {v['passed']} |" for k, v in robust.items()]
    if not scale.get("skipped"):
        lines += ["", "## Scale check", "",
                  f"{scale['records']} records in {len(scale['input_files'])} gzip files "
                  f"({scale['input_bytes']} bytes compressed, {scale['decompressed_bytes']} bytes as JSON). "
                  f"Wall time {scale['wall_seconds']} s, peak RSS {scale['peak_rss_kib']} KiB "
                  f"({scale['rss_method']}), Python traced peak {scale['python_peak_traced_bytes']} bytes "
                  f"({scale['traced_method']})."]
    failed = [a for a in asserts.items if not a["passed"]]
    if failed:
        lines += ["", "## Failed assertions", ""]
        lines += [f"- {a['condition']} {a['scenario'] or ''} {a['check']}" for a in failed]
    return "\n".join(lines) + "\n"


def evaluate_cli(args):
    try:
        loaded = load_suite(args.suite)
        out = FreshDir(args.output)
    except (SuiteError, OutputError, KeyError, ValueError) as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2
    try:
        with out as tmp:
            info = run_suite(loaded, tmp, include_scale=not os.environ.get("P08_SKIP_SCALE"))
    except (OSError, SuiteError) as exc:
        sys.stderr.write(f"error: evaluation did not finish: {exc}\n")
        return 2
    sys.stdout.write(f"{'all assertions passed' if info['all_assertions_passed'] else 'some assertions FAILED'}, "
                     f"{len(info['conditions'])} conditions and {len(info['robustness_cases'])} robustness cases "
                     f"-> {out.target}\n")
    return 0 if info["all_assertions_passed"] else 1
