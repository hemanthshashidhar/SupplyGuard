# Threat model

Assume an authorized analyst is reading a repository controlled by an untrusted contributor. Trust the installed scanner, interpreter, operating system, operator-selected policy/baseline, state directory and its ancestors. A local attacker with write access to these trusted files is outside the model. Use a dedicated OS account for CI. Keep the checkout separate from the installed scanner and from previous trusted baselines.

## Input boundaries

* Open the selected directory and descendants with O_NOFOLLOW. Open child entries relative to directory descriptors. Recheck the opened file type and bound the read even if its size changes. Ignore symlinks, devices, FIFOs and excluded trees.
* Inventory admits 2,048 UTF-8 files, 256 KiB per file, 16 MiB of content, 80,000 lines, 12,000 entries and 20 levels of recursion. Long Python logical statements have a 512-token budget. A hit on a resource limit records a coverage gap. A scanner retains up to 2,048 observations. Large projects should scan smaller authorized subtrees.
* The path grammar rejects controls, non-ASCII characters and long token-like components. Candidate values used by the built-in detectors are also screened against exported filenames and package metadata. The intentionally conservative path filter can exclude legitimate names. Treat package identity and file paths as potentially confidential metadata.
* The analyzers read bytes and parse ASTs, TOML and PEP 508 declarations. The runner never imports target modules, follows requirement includes, launches builds or consults target hooks. No VCS history is read.
* External binaries receive an argument vector, clean environment, private home, a sanitized copy of eligible files and bundled rules. No repository config, ignore file or original name enters the subprocess directory. The subprocess group is killed on timeout. CPU time, address space, output file size and descriptor limits apply. Tool stdout/stderr are discarded. Tool-generated JSON may contain source in the private temporary directory during execution. Abrupt host shutdown can leave temporary files.
* Offline is the default. The HTTP client disables environment proxies and redirects. Online mode permits a fixed HTTPS OSV endpoint and discloses only exact PyPI names and versions. Package names can identify private projects. The cache expires after 24 hours. A 429 ends further network lookups for that scan.
* No source snippets, credential digests or raw tool messages belong in a persisted finding. Report text uses catalog strings, fixed diagnostics and normalized metadata. HTML escapes dynamic content. Restrict SQLite history and cache to an operator-owned private directory.

## Residual risks

The compiler, YAML/TOML parsers and optional native executables remain trusted attack surfaces. Resource controls reduce common exhaustion paths. In-process Python plugins share process privileges. Snapshot discovery can observe different files at different moments during concurrent checkout changes. Use a read-only checkout when exact reproducibility matters. Excluded languages, encodings, key formats and unusual paths reduce coverage. For OS-enforced offline operation run in a container with networking disabled, read-only target mount and external CPU/memory limits. The CLI does not implement an OS network sandbox.
