# Scanner plugins

Implement the structural Scanner protocol in model.py. Supply a unique name, adapter version, supported scope, availability check and scan(files) method. Register an instance in engine.scan and its name in the policy validator. Registration is explicit in trusted installed code. Repository files cannot load plugins.

Return a Result with normalized Finding objects. Use Result.add to enforce the observation budget and Result.gap for partial work. Use skipped for a disabled integration, unavailable for a requested but missing binary, failed for execution or decoding failure, and completed for a finished supported scope. The orchestrator isolates exceptions as fixed diagnostics. It executes at most three jobs concurrently. Built-in work must bound its own inputs. Arbitrary threads cannot be forcibly stopped.

## External adapters

Install compatible trusted Semgrep 1.x and Gitleaks 8.x with the dir subcommand in /usr/local/bin, /usr/bin, or beside the SupplyGuard interpreter. Run supplyguard doctor then pass --external. The adapter resolves absolute executable paths outside the target. Tool output is checked against snapshot names, row structure, rule IDs and positive line numbers. Only explicitly mapped rules can emit a normalized finding. The Semgrep rule recognizes eval; Gitleaks checks the configured access identifier format. Expanding the local rules also requires a normalization mapping and tests.

Use a separate integration test with each real supported version before deploying it in a gate. The local test harness substitutes deterministic executables so parser failures, slow tools and privacy boundaries can be tested without downloading tools.
