# Enforcing a policy in CI

Install the reviewed SupplyGuard wheel and its constrained runtime dependencies into a dedicated environment outside the target checkout. Keep the policy, baseline and installation source under trusted maintainer control. In pull-request CI, load those files from the protected base revision. Install only SupplyGuard dependencies. Give the job read-only repository permissions.

For example, a job that already has the trusted tool and policy bundle can use this step.

```yaml
- name: Enforce new high severity findings
  shell: bash
  run: |
    export SUPPLYGUARD_STATE="$RUNNER_TEMP/supplyguard-state"
    supplyguard scan "$GITHUB_WORKSPACE" --offline \
      --policy "$RUNNER_TEMP/trusted/policy.yml" \
      --baseline "$RUNNER_TEMP/trusted/baseline.json" \
      --format sarif > "$RUNNER_TEMP/results.sarif"
```

Exit 0 means the configured gate passed within its required scope. Exit 1 means a policy violation. Exit 2 identifies a CLI, input, storage or configuration error. Exit 3 identifies an incomplete required scan and takes precedence over violations. An incomplete dependency intelligence check is reported explicitly and becomes blocking when dependencies is required. Unknown versions may need a lockfile or a policy decision about the scope. Declaring semgrep or gitleaks required also requires enabling external scanning.

The project workflow exercises both expected success and expected policy rejection, builds distributions, checks package metadata and generates SARIF and CycloneDX artifacts. It does not upload findings to a third-party security service. Hosted workflow execution remains unverified locally.
