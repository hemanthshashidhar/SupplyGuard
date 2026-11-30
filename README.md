# SupplyGuard

SupplyGuard helps a reviewer answer three questions about a local checkout. Which security-relevant patterns are present? What did the scanners actually cover? Does this change introduce a policy violation?

The POSIX Python CLI combines an original AST analyzer, credential heuristics, a dependency inventory and optional external scanners. A private SQLite history preserves the evidence needed to reproduce a gate decision. Scans run offline by default.

## Install and try it

From this trusted project directory on Linux with Python 3.12–3.14:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -c constraints.txt '.[ui,sbom]'
supplyguard doctor
supplyguard scan demo --offline
supplyguard scan demo --offline --format json
supplyguard baseline compare demo --baseline examples/baseline.json --policy examples/policy.yml
```

The core install is `python -m pip install -c constraints.txt .`. The full UI uses Typer, Rich and Pydantic. The lean profile shares command handlers and dataclass fields using Click and the standard library. CycloneDX generation uses the optional cyclonedx-python-lib package. Runtime constraints pin the lean POSIX dependency set. Optional and development dependencies use compatibility bounds.

```bash
mkdir -p reports
supplyguard scan demo --offline --format sarif > reports/demo.sarif
supplyguard report --format html > reports/demo.html
supplyguard history
supplyguard scan demo --offline --sbom reports/components.json
supplyguard scan demo --fail-on high     # expected exit 1
```

The default private state directory is ~/.local/state/supplyguard. Set SUPPLYGUARD_STATE or use the global --state option for isolated runs. Place state outside the target. Supply a new path for --sbom or baseline create. Shell redirections follow ordinary shell overwrite semantics.

## Architecture

```mermaid
flowchart LR
  R[Read-only repository] --> I[Bounded file inventory]
  I --> A[AST rules]
  I --> T[Secrets and configuration]
  I --> D[Dependencies and OSV cache]
  I --> X[Optional external adapters]
  A --> N[Normalized findings and provenance]
  T --> N
  D --> N
  X --> N
  N --> G[Baseline, risk and policy]
  G --> H[(SQLite history)]
  G --> O[Terminal, JSON, SARIF, HTML]
```

The engine retains source severity and confidence, CWE, location, dependency identity, fixed evidence text, remediation and timestamp. Each report includes coverage, severity distribution, policy decisions and the factors that contributed to each priority.

## Scanner coverage

| Scanner | Supported input | Coverage boundary |
|---|---|---|
| Python AST | eval/exec, pickle, shell-enabled subprocess, constructed OS commands, weak hashes, disabled TLS, formatted SQL, mktemp, credential literals, unsafe YAML loaders | Syntax and simple aliases. Heuristic rules can flag safe contexts. |
| Secrets | Credential formats and contextual assignments with entropy filtering | No credential validation or commit history. |
| Configuration | Explicit root USER instructions in Dockerfiles | Per instruction, without final-stage inference. |
| Dependencies | requirements*.txt, PEP 621 dependencies and optional groups, registry packages in uv.lock | Declarations and lock entries. No resolution, installation, marker evaluation or dependency graph inference. |
| Semgrep / Gitleaks | Opt-in local executables with bundled rules | Selected eval and credential-format rules on a private snapshot. |

Dependency status distinguishes vulnerable, no_match, unresolved, unchecked and data_unavailable. A fresh negative cache entry means that the queried source returned no matching advisory. A cold offline scan of an exact version reports missing data. Use --online only when authorized to send exact package names and versions to OSV. [OSV query specification](https://google.github.io/osv.dev/post-v1-query/)

## Terminal demonstration

The synthetic demo has four inventoried files. The AST and secret scanners both flag cases.py line 21. Their two observations consolidate into SG009, retaining both scanner names. SG006 points to disabled TLS verification at line 18. The safe controls include a parameterized query and a request with verification enabled. Inspect the fixture as text.

```text
SG009 high     cases.py:21  Credential literal candidate
  Rotate the credential and inject a replacement at runtime.
Coverage: ast completed, secrets completed, configuration completed,
          dependencies partial, semgrep skipped, gitleaks skipped
```

This excerpt abbreviates the terminal layout. The committed labeled measurement records 12 true positives, zero false positives and zero false negatives, with 13 observations consolidated into 12 findings. Precision and recall were both 1.00 on this deliberately small corpus. The five-run median was 10.7 ms on the local Python 3.14 host. Timing samples and methodology are included in [evaluation data](examples/evaluation.json) and [evaluation notes](docs/EVALUATION.md).

## Gate new findings while recording existing debt

```yaml
fail_new: high
sensitive: true
required: [ast, secrets]
restricted: [forbidden-example]
```

Create a reviewed reference with `supplyguard baseline create demo --output reviewed.json`. Run `supplyguard scan demo --baseline reviewed.json --policy examples/policy.yml` to evaluate new findings. Require dependencies when unresolved versions or missing advisory data must block CI. Use fail_on for all findings, fail_secrets for secret candidates, and documented exact path/rule suppressions for reviewed exceptions. CLI --fail-on overrides the policy's general severity threshold.

| Exit | Meaning |
|---|---|
| 0 | Configured gate passed |
| 1 | Policy violation |
| 2 | Usage, configuration or execution error |
| 3 | Incomplete required coverage |

## Development and deployment

```bash
make install
make check
make evaluate
make build
docker build -t supplyguard:local .
docker run --rm --network none -v "$PWD/demo:/target:ro" supplyguard:local scan /target --offline
```

The GitHub Actions workflow installs the project, checks lint/types/tests and package metadata, exercises policy rejection and saves SARIF and SBOM artifacts. For a consumer pipeline, install the scanner separately from the target and read policy from a protected source. [CI example](docs/CI_INTEGRATION.md)

## Security and extension notes

The scanner uses bounded descriptor-relative reads, skips symbolic links, rejects unsafe path names and confines external tools to sanitized input names. Discovered credentials and source snippets are withheld from reports and history. Dependencies with unknown versions remain unresolved. Baseline matching can lose identity after renames or repeated same-family edits. No cross-function taint analysis, transitive resolution or exploitability assessment is performed.

Future priorities are independent labeled corpora, real scanner version matrices, isolated parser workers, stronger semantic matching and hash-locked optional toolchains. Trivy and a web frontend are deferred.

[Architecture](docs/ARCHITECTURE.md) · [Threat model](docs/THREAT_MODEL.md) · [Rule development](docs/RULE_DEVELOPMENT.md) · [Scanner plugins](docs/SCANNER_PLUGINS.md) · [Risk scoring](docs/RISK_SCORING.md) · [Interview walkthrough](docs/INTERVIEW_GUIDE.md)
