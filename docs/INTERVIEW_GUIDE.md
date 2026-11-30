# Five-minute interview demonstration

1. Run supplyguard doctor. Explain the difference between tool availability and scan completion. Walk through the trust boundary from directory descriptors to an immutable inventory.
2. Run supplyguard scan demo --offline --fail-on high. Show the nonzero policy decision and SG009 at cases.py line 21. Two scanners produced this single normalized credential candidate. The result contains remediation and a location, with the literal withheld.
3. Open cases.py as text. Follow the alias codec.loads from an Import node to a Call node. Compare the formatted SQL expression with the parameterized safe control. Discuss why an execute method name alone cannot prove the receiver is a database cursor.
4. Run supplyguard baseline compare demo --baseline examples/baseline.json --policy examples/policy.yml. Existing findings remain visible. Copy demo to a temporary directory, append an eval call as text and repeat the comparison on that copy. The new high-severity observation blocks the gate. Deleting that added line restores the earlier decision.
5. Inspect the JSON packages and scanner states. Explain exact pin, broad constraint, fresh negative cache entry and missing intelligence. Only exact identity is sent when online is selected. A CycloneDX component inventory can include unresolved packages; a graph of every deployed dependency requires additional evidence.
6. Render a stored scan as SARIF or HTML and run the evaluation script. Show the difference between 13 producer observations and 12 labeled sites. Identify the boundary of the performance claim.

## Design discussion

* A thread pool overlaps scanner work and external I/O. Shared immutable input avoids multiple live traversals. Python CPU-bound visitors still compete for the interpreter. A process-per-parser design would add isolation at the cost of serialization and memory.
* Fingerprints omit source text and credentials. Per-family scope and ordinal improve stability under line shifts. Two identical uses in one function can exchange identity when one is removed.
* A file can contain an intentionally weak hash for a checksum. The explicit usedforsecurity=False case reduces noise, but local context can remain ambiguous. Suppressions preserve visibility and require a rationale.
* Priority exposes a deterministic additive breakdown. Severity gates remain interpretable when risk weights change. Missing OSV severity remains unknown.
* Built-in and external scanner failure paths retain diagnostics. A partial scan can still provide actionable results. Baselines avoid calling missing findings resolved when observation coverage is incomplete.
* Production deployment would need independent corpora, pinned scanner compatibility tests, OS containment, retention policies and policy ownership controls.
