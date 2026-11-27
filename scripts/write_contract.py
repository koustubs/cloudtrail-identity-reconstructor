"""Write a contract file that pins the suite inputs before a measured run."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from p08_lab.evaluate import condition_ids  # noqa: E402
from p08_lab.metrics import METRICS_VERSION  # noqa: E402

CONDITION_FILES = ["run.json", "metrics.json", "truth/manifest.json", "truth/truth.json",
                   "analysis/analysis.json", "analysis/report.md"]
RUN_FILES = ["run.json", "metrics.json", "assertions.json", "summary.md", "MANIFEST.json"]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--suite", required=True)
    ap.add_argument("--name", required=True)
    ap.add_argument("--output", required=True)
    args = ap.parse_args()
    suite_path = Path(args.suite).resolve()
    suite = json.loads(suite_path.read_text())
    base = suite_path.parent
    pinned = {"suite": digest(suite_path), "expectations": digest(base / suite["expectations"]),
              "robustness": digest(base / suite["robustness"]), "scale": digest(base / suite["scale"]["spec"])}
    pinned.update({f"ledger:{n}": digest(base / n) for n in suite["scenarios"]})
    cases = json.loads((base / suite["robustness"]).read_text())
    contract = {
        "contract": args.name,
        "suite": suite["suite"],
        "pinned_sha256": pinned,
        "conditions": condition_ids(suite),
        "robustness_cases": [c["id"] for c in cases["list"]],
        "condition_files": CONDITION_FILES,
        "robustness_files": ["run.json", "expected.json", "analysis/analysis.json"],
        "run_files": RUN_FILES,
        "metrics_version": METRICS_VERSION,
        "expected_assertions_min": 1,
    }
    out = Path(args.output)
    if out.exists():
        sys.exit(f"{out} already exists; contracts are not rewritten, make a new version")
    out.write_text(json.dumps(contract, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
