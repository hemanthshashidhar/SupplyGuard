# Evaluation method

Run python scripts/evaluate.py in the installed environment. examples/labels.json is the reviewed ground truth for the synthetic demo. The matching unit is a multiset of (relative path, line, stable rule ID). A duplicate result left after consolidation counts as an extra positive. Unlabeled output counts as a false positive; missing labeled sites count as false negatives. The controls function includes safe counterparts, such as parameter binding and certificate verification.

The harness runs five offline scans with external scanners disabled and an isolated state directory shared for the five scans. Timing covers inventory, scanner execution, cache access, normalization and policy, excluding CLI startup, history insertion and rendering. The committed examples/evaluation.json records all durations and the median. The demo has an exact pin without cached intelligence and a broad constraint. Neither contributes a labeled vulnerability. Separate mocked OSV tests exercise positive and negative advisory matches.

This corpus was constructed alongside the rules. Its precision and recall describe only these labeled sites. It does not estimate general repository performance, scanner coverage on novel patterns, vulnerability prevalence, or real-world exploitability.

## Observed result

On the Python 3.14.10 workspace host, five offline runs produced a median of 10.739 ms. All 12 labeled sites matched, with 0 extra and 0 missed. Four files yielded 13 raw observations. The SG009 merge accounted for the difference between raw and normalized counts. The standard-library test runner also executes the pytest-compatible suite in restricted installations.
