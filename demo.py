"""Read and normalize two synthetic event records, emitting aggregate counts only."""
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
from p08_trace.acquire import acquire
from p08_trace.model import Rejected, normalise


def main():
    event = {"eventVersion": "1.08", "eventID": "synthetic-event-1", "eventTime": "2026-01-01T00:00:00Z",
             "eventSource": "example.invalid", "eventName": "ExampleRead", "userIdentity": {"type": "IAMUser"}}
    malformed = {**event, "eventID": "synthetic-event-2", "eventTime": "no time recorded"}
    with TemporaryDirectory() as directory:
        path = Path(directory) / "synthetic.json"
        path.write_text(json.dumps({"Records": [event, malformed]}), encoding="utf-8")
        inputs = acquire([path])
        accepted = rejected = 0
        for item in inputs.occurrences:
            try:
                normalise(item.record)
                accepted += 1
            except Rejected:
                rejected += 1
    if inputs.incomplete or (accepted, rejected) != (1, 1):
        raise RuntimeError("normalization did not match the synthetic fixture expectation")
    print(json.dumps({"records_with_valid_metadata": accepted, "records_rejected": rejected}))


if __name__ == "__main__":
    main()
