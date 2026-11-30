# Architecture

The CLI accepts an explicit scan root, operator policy and private state directory. Inventory walks directory descriptors once and produces an immutable tuple of UTF-8 documents. A maximum of three concurrent scanner jobs share this snapshot. The analysis workers never receive an instruction to import a scanned module.

| Module | Contract |
|---|---|
| inventory | Apply file, directory, lexical and total-work budgets. Record partial coverage. |
| analysis / secrets | Convert syntax and text observations into catalog rules and coordinates. |
| dependencies | Parse package declarations, query or replay exact-version advisory records. |
| external / limit_exec | Map synthetic snapshot names to safe paths and constrain trusted subprocesses. |
| engine / model | Consolidate evidence, track baseline identity, prioritize and evaluate policy. |
| reporting / cli | Persist versioned normalized reports and render the selected view. |

## Identity and baseline decisions

Within a scan, the merge key contains path, rule family, package, version, advisory, line and the observation's ordinal within that producer on that line. The AST scanner and bundled Semgrep evaluation rule explicitly map to SG001. The secret assignment heuristic and AST literal detector map to SG009. Different families on one line survive. The merge preserves all contributing scanner names. Two related families can intentionally survive when a credential matches both a known format and a literal-assignment rule.

Across scans the SHA-256 key uses family, path, dependency identity, a digest of the enclosing AST scope when available, and occurrence within that group. Blank lines usually preserve identity. Moving files, renaming functions or inserting an earlier same-family observation can change correspondence. Baselines contain fingerprints, provenance and coverage. A missing prior finding with incomplete current producer or inventory coverage is classified as unverified. A new finding means absent from the selected reference. Prior partial coverage can explain its absence.

## Persistence and policy

Each scan inserts one JSON document in a SQLite transaction. Storage uses schema version 1 and rejects unknown versions. Separate SQLite transactions cache only normalized OSV advisory fields. History IDs are local to the state directory. The baseline is an explicitly created file and creation uses exclusive mode.

Policy thresholds use source severity. A project sensitivity change can reorder the report without changing the severity gate. Trusted suppressions retain the finding and its score, and match a rule and exact path. Their reasons live in the policy file. The dependency restriction gate also inspects unresolved declarations.
