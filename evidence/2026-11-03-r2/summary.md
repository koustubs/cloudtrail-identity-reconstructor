# Evaluation run, suite-v2

Data: controlled synthetic CloudTrail-shaped records rendered from the ledgers; not AWS output.

Tool commit `972efec3a71a6800f6dcbf8f783fc730250f5550`, dirty=False, Python 3.13.18 on Linux-6.18.44-fc-v230-x86_64-with-glibc2.39.

Assertions: 184 of 184 passed.

Pooled over all six scenarios. Grouping numbers are pairwise. Origin edges are tp/fp/fn over edges whose endpoints both survived. Coverage values are fractions of retained AssumedRole events.

| condition | exit | removed iss/act | main P | main R | main cov | main false merges | base P | base R | base false merges | origin tp/fp/fn | visible cov | observable rec | full chain obs |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| complete | 0 | 0/0 | 1.0 | 0.808511 | 0.932203 | 0 | 0.594595 | 0.93617 | 30 | 23/0/8 | 0.724138 | 1.0 | 0.928571 |
| shuffled-s101 | 0 | 0/0 | 1.0 | 0.808511 | 0.932203 | 0 | 0.594595 | 0.93617 | 30 | 23/0/8 | 0.724138 | 1.0 | 0.928571 |
| shuffled-s202 | 0 | 0/0 | 1.0 | 0.808511 | 0.932203 | 0 | 0.594595 | 0.93617 | 30 | 23/0/8 | 0.724138 | 1.0 | 0.928571 |
| shuffled-s303 | 0 | 0/0 | 1.0 | 0.808511 | 0.932203 | 0 | 0.594595 | 0.93617 | 30 | 23/0/8 | 0.724138 | 1.0 | 0.928571 |
| duplicated-s101 | 0 | 0/0 | 1.0 | 0.808511 | 0.932203 | 0 | 0.594595 | 0.93617 | 30 | 23/0/8 | 0.724138 | 1.0 | 0.928571 |
| duplicated-s202 | 0 | 0/0 | 1.0 | 0.808511 | 0.932203 | 0 | 0.594595 | 0.93617 | 30 | 23/0/8 | 0.724138 | 1.0 | 0.928571 |
| duplicated-s303 | 0 | 0/0 | 1.0 | 0.808511 | 0.932203 | 0 | 0.594595 | 0.93617 | 30 | 23/0/8 | 0.724138 | 1.0 | 0.928571 |
| loss-10-s101 | 0 | 4/7 | 1.0 | 0.777778 | 0.923077 | 0 | 0.607143 | 0.944444 | 22 | 21/0/6 | 0.686275 | 1.0 | 0.911765 |
| loss-10-s202 | 0 | 4/7 | 1.0 | 0.823529 | 0.942308 | 0 | 0.574074 | 0.911765 | 23 | 18/0/9 | 0.627451 | 0.969697 | 0.928571 |
| loss-10-s303 | 0 | 5/6 | 1.0 | 0.771429 | 0.924528 | 0 | 0.578947 | 0.942857 | 24 | 21/0/6 | 0.660377 | 1.0 | 0.941176 |
| loss-30-s101 | 0 | 13/15 | 1.0 | 0.826087 | 0.953488 | 0 | 0.540541 | 0.869565 | 17 | 15/0/4 | 0.52381 | 1.0 | 0.95 |
| loss-30-s202 | 0 | 13/15 | 1.0 | 0.733333 | 0.909091 | 0 | 0.571429 | 0.933333 | 21 | 11/0/5 | 0.372093 | 1.0 | 0.923077 |
| loss-30-s303 | 0 | 12/16 | 1.0 | 0.714286 | 0.906977 | 0 | 0.619048 | 0.928571 | 16 | 12/0/6 | 0.428571 | 1.0 | 0.923077 |
| loss-50-s101 | 0 | 23/27 | 1.0 | 0.769231 | 0.935484 | 0 | 0.565217 | 1.0 | 10 | 7/0/1 | 0.354839 | 1.0 | 1.0 |
| loss-50-s202 | 0 | 22/28 | 1.0 | 0.75 | 0.903226 | 0 | 0.434783 | 0.833333 | 13 | 7/0/2 | 0.290323 | 1.0 | 0.666667 |
| loss-50-s303 | 0 | 24/26 | 1.0 | 0.615385 | 0.878788 | 0 | 0.578947 | 0.846154 | 8 | 6/0/2 | 0.272727 | 0.9 | 0.857143 |
| drop-issuance | 0 | 2/0 | 1.0 | 0.804348 | 0.931034 | 0 | 0.589041 | 0.934783 | 30 | 21/0/8 | 0.54386 | 1.0 | 0.903226 |
| drop-field | 0 | 0/0 | 1.0 | 0.702128 | 0.898305 | 0 | 0.594595 | 0.93617 | 30 | 22/0/9 | 0.586207 | 1.0 | 0.882353 |
| relabel-s202 | 0 | 0/0 | 1.0 | 0.808511 | 0.932203 | 0 | 0.594595 | 0.93617 | 30 | 23/0/8 | 0.724138 | 1.0 | 0.928571 |
| relabel-s303 | 0 | 0/0 | 1.0 | 0.808511 | 0.932203 | 0 | 0.594595 | 0.93617 | 30 | 23/0/8 | 0.724138 | 1.0 | 0.928571 |
| relabel-s404 | 0 | 0/0 | 1.0 | 0.808511 | 0.932203 | 0 | 0.594595 | 0.93617 | 30 | 23/0/8 | 0.724138 | 1.0 | 0.928571 |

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
| D7-time-out-of-range | 0 | partial | True |
| D7-optional-time-out-of-range | 0 | complete | True |
| D8-fraction-after-whole-second | 0 | complete | True |
| D8-whole-second-before-fraction | 0 | complete | True |
| D8-nanoseconds-kept | 0 | partial | True |

## Scale check

18450 records in 4 gzip files (1348146 bytes compressed, 18158590 bytes as JSON). Wall time 4.687 s, peak RSS 182408 KiB (ru_maxrss of the analyse child process, Linux reports KiB), Python traced peak 161826142 bytes (tracemalloc peak in a separate in-process run; Python allocations only, not RSS).
