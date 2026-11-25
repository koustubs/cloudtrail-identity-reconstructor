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
