# Developing rules

Add a stable catalog entry to analysis.py with a new SG identifier, description, category, source severity, confidence, CWE and actionable remediation. Preserve identifiers when refining a detector. Add the rule to RULES and its corresponding description. Catalog text may be reported verbatim.

Resolve names through Visitor.name and test literal keyword values by AST type and identity. An attribute named execute plus a formatted argument is heuristic. Resolution supports ordinary imports and aliases with nested function/class scope tracking. Rebinding, star imports, object types and interprocedural flow are outside coverage.

For every change add a labeled positive site and a safe counterpart. Include alias and positional/keyword cases where significant. Keep payloads synthetic and inert. Run the unit suite, evaluate the label manifest and review the normalized finding, including its fingerprint and guidance.

For context-specific exceptions add a policy suppression with rule, exact path and a nonempty review reason. This is also the secret allowlist. Suppression flags are visible in JSON and SARIF. All matching occurrences in that file qualify. Never copy credential values into an exception reason.
