# Delivery checks

- [x] Inspect host, establish package and versioned scan model.
- [x] Execute original analysis and safe/positive fixture tests.
- [x] Exercise dependency parsing, mocked OSV, cache and offline cases.
- [x] Verify deduplication, scores, policy exit codes, suppressions and baselines.
- [x] Exercise external adapters with controlled executables and process timeouts.
- [x] Build a wheel and source distribution. Install the wheel in a workspace venv.
- [x] Run tests through the installed lean package. Generate JSON, HTML and SARIF.
- [x] Record five offline measurements and verify synthetic labels.
- [x] Document the threat model, CI integration, development and interview demo.
- [ ] Connected verification of optional Typer/Rich/Pydantic and CycloneDX profiles, real Semgrep/Gitleaks binaries, live OSV and Docker build.
- [ ] Run pytest, Ruff, mypy, Twine and official SARIF schema validation in hosted CI. The local runner used unittest for the same test cases.

The package index is inaccessible in the execution environment. Local install verification used the host's matching installed runtime distributions to provision an otherwise isolated Python 3.14 venv. No hosted run, publication or push was performed.
