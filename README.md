# P08: CloudTrail Identity Reconstructor

I built an analyzer to trace session relationships in CloudTrail-format records while leaving unsupported links unresolved. I evaluated it against synthetic scenarios with known session histories, then repeated the comparison with reordered, duplicated, and deliberately incomplete observations.

| Check | Recorded outcome |
| --- | ---: |
| Evaluator assertions passed | 184 of 184 |
| Independent verifier checks passed | 384 of 384 |
| Evidence conditions evaluated | 21 |
| Records in the synthetic scale fixture | 18,450 |
| Wall time and peak resident memory in one scale run | 4.69 s, 182,408 KiB |

Missing observations reduced coverage in some tests. The findings support session-level links in these fixtures; they do not identify the person behind a session or establish accuracy on real CloudTrail data. The scale result is one run on one machine, not a production benchmark. This case study contains no event records or implementation.

## Runnable subset: synthetic event normalization

Creates two fictional event records in a temporary folder and runs the original local reader and normalizer. It reports one record with valid metadata and one rejection. It does not use real AWS logs, reconstruct identities, contact AWS, or report any event fields.

Run with Python 3.11 or later. No external package is required.

    python3 demo.py

The demo checks its expected aggregate result and exits nonzero if it differs. The measured results above are from the original project, not this subset.
