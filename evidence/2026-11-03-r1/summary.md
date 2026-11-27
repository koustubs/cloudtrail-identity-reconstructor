# Evaluation run, suite-v1

Data: controlled synthetic CloudTrail-shaped records rendered from the ledgers; not AWS output.

Tool commit `ecd7ded2f48026caca51810c9031b1723c066a53`, dirty=False, Python 3.13.18 on Linux-6.18.44-fc-v230-x86_64-with-glibc2.39.

Assertions: 114 of 114 passed.

Pooled over all six scenarios. Grouping numbers are pairwise. Origin edges are tp/fp/fn over edges whose endpoints both survived. Coverage values are fractions of retained AssumedRole events.

| condition | exit | removed iss/act | main P | main R | main cov | main false merges | base P | base R | base false merges | origin tp/fp/fn | visible cov | observable rec | full chain obs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| complete | 0 | 0/0 | 1.0 | 0.804348 | 0.897436 | 0 | 0.597222 | 0.934783 | 29 | 10/0/2 | 0.736842 | 1.0 | 1.0 |
| shuffled-s101 | 0 | 0/0 | 1.0 | 0.804348 | 0.897436 | 0 | 0.597222 | 0.934783 | 29 | 10/0/2 | 0.736842 | 1.0 | 1.0 |
| shuffled-s202 | 0 | 0/0 | 1.0 | 0.804348 | 0.897436 | 0 | 0.597222 | 0.934783 | 29 | 10/0/2 | 0.736842 | 1.0 | 1.0 |
| shuffled-s303 | 0 | 0/0 | 1.0 | 0.804348 | 0.897436 | 0 | 0.597222 | 0.934783 | 29 | 10/0/2 | 0.736842 | 1.0 | 1.0 |
| duplicated-s101 | 0 | 0/0 | 1.0 | 0.804348 | 0.897436 | 0 | 0.597222 | 0.934783 | 29 | 10/0/2 | 0.736842 | 1.0 | 1.0 |
| duplicated-s202 | 0 | 0/0 | 1.0 | 0.804348 | 0.897436 | 0 | 0.597222 | 0.934783 | 29 | 10/0/2 | 0.736842 | 1.0 | 1.0 |
| duplicated-s303 | 0 | 0/0 | 1.0 | 0.804348 | 0.897436 | 0 | 0.597222 | 0.934783 | 29 | 10/0/2 | 0.736842 | 1.0 | 1.0 |
| loss-10-s101 | 0 | 2/4 | 1.0 | 0.771429 | 0.885714 | 0 | 0.6 | 0.942857 | 22 | 9/0/2 | 0.647059 | 1.0 | 1.0 |
| loss-10-s202 | 0 | 1/5 | 1.0 | 0.823529 | 0.911765 | 0 | 0.584906 | 0.911765 | 22 | 9/0/2 | 0.69697 | 1.0 | 1.0 |
| loss-10-s303 | 0 | 1/5 | 1.0 | 0.764706 | 0.882353 | 0 | 0.581818 | 0.941176 | 23 | 9/0/2 | 0.647059 | 1.0 | 1.0 |
| loss-30-s101 | 0 | 4/11 | 1.0 | 0.826087 | 0.925926 | 0 | 0.540541 | 0.869565 | 17 | 6/0/1 | 0.5 | 1.0 | 1.0 |
| loss-30-s202 | 0 | 8/7 | 1.0 | 0.733333 | 0.875 | 0 | 0.583333 | 0.933333 | 20 | 5/0/1 | 0.322581 | 1.0 | 1.0 |
| loss-30-s303 | 0 | 6/9 | 1.0 | 0.703704 | 0.866667 | 0 | 0.625 | 0.925926 | 15 | 6/0/2 | 0.413793 | 1.0 | 1.0 |
| loss-50-s101 | 0 | 10/17 | 1.0 | 0.75 | 0.904762 | 0 | 0.545455 | 1.0 | 10 | 4/0/0 | 0.380952 | 1.0 | 1.0 |
| loss-50-s202 | 0 | 10/17 | 1.0 | 0.75 | 0.863636 | 0 | 0.434783 | 0.833333 | 13 | 2/0/0 | 0.181818 | 1.0 | not_applicable |
| loss-50-s303 | 0 | 10/17 | 1.0 | 0.583333 | 0.818182 | 0 | 0.555556 | 0.833333 | 8 | 4/0/1 | 0.318182 | 1.0 | 1.0 |
| drop-issuance | 0 | 2/0 | 1.0 | 0.8 | 0.894737 | 0 | 0.591549 | 0.933333 | 29 | 8/0/2 | 0.459459 | 1.0 | 1.0 |
| drop-field | 0 | 0/0 | 1.0 | 0.695652 | 0.846154 | 0 | 0.597222 | 0.934783 | 29 | 9/0/3 | 0.526316 | 1.0 | 1.0 |
| relabel-s202 | 0 | 0/0 | 1.0 | 0.804348 | 0.897436 | 0 | 0.597222 | 0.934783 | 29 | 10/0/2 | 0.736842 | 1.0 | 1.0 |
| relabel-s303 | 0 | 0/0 | 1.0 | 0.804348 | 0.897436 | 0 | 0.597222 | 0.934783 | 29 | 10/0/2 | 0.736842 | 1.0 | 1.0 |
| relabel-s404 | 0 | 0/0 | 1.0 | 0.804348 | 0.897436 | 0 | 0.597222 | 0.934783 | 29 | 10/0/2 | 0.736842 | 1.0 | 1.0 |

## Robustness cases

| case | exit | state | passed |
| --- | --- | --- | --- |
| D2-malformed-json | 2 | incomplete | True |
| D2-mixed-lines | 0 | partial | True |
| D2-size-and-depth | 0 | partial | True |
| D3-gzip-truncated | 2 | incomplete | True |
| D3-gzip-bad-crc | 2 | incomplete | True |
| D3-gzip-oversized | 2 | incomplete | True |
| C4-unsupported-carriers | 2 | incomplete | True |
| C4-out-of-profile | 0 | complete | True |
| D6-time-forms | 0 | complete | True |
| C1-conflicting-copies | 0 | complete | True |
| C1-conflicting-copies-reversed | 0 | complete | True |
| C3-account-contradiction | 0 | complete | True |

## Scale check

18450 records in 4 gzip files (1348146 bytes compressed, 18158590 bytes as JSON). Wall time 5.053 s, peak RSS 172860 KiB (ru_maxrss of the analyse child process, Linux reports KiB), Python traced peak 153061118 bytes (tracemalloc peak in a separate in-process run; Python allocations only, not RSS).
