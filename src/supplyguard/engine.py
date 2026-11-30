from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
import json
from pathlib import Path
import re
import time
from typing import Any
import yaml
from packaging.utils import canonicalize_name
from .analysis import AstScanner, DESCRIPTIONS, RULES
from .dependencies import Dependencies
from .external import Adapter
from .inventory import inventory
from .model import Finding, LEVELS, Result, Scanner, Source, digest
from .secrets import Configuration, Secrets

LIMITS = ["Static signatures and syntactic heuristics only.", "Coverage is limited to the inventoried UTF-8 files.",
          "Dependency intelligence covers exact declared pins and supported lock entries."]
NAMES = {"inventory", "ast", "dependencies", "secrets", "configuration", "semgrep", "gitleaks"}


def read_input(path: Path) -> str:
    with path.open("rb") as fp:
        data = fp.read(2_000_001)
    if len(data) > 2_000_000:
        raise ValueError("input too large")
    return data.decode()


@dataclass
class Policy:
    fail_on: str | None = None
    fail_new: str | None = None
    fail_secrets: bool = False
    required: list[str] = field(default_factory=list)
    restricted: list[str] = field(default_factory=list)
    sensitive: bool = False
    suppressions: list[dict[str, str]] = field(default_factory=list)


class PolicyLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        keys = [self.construct_object(key, deep=deep) for key, _ in node.value]
        if len(set(keys)) != len(keys):
            raise ValueError("duplicate policy key")
        return super().construct_mapping(node, deep)


def load_policy(path: Path | None) -> Policy:
    if path is None:
        return Policy()
    raw = read_input(path)
    if len(raw) > 65536 or any(isinstance(t, (yaml.AliasToken, yaml.AnchorToken)) for t in yaml.scan(raw)):
        raise ValueError("unsupported policy structure")
    p = Policy(**yaml.load(raw, Loader=PolicyLoader))
    if any(x is not None and x not in LEVELS[1:] for x in (p.fail_on, p.fail_new)):
        raise ValueError("invalid severity")
    if type(p.fail_secrets) is not bool or type(p.sensitive) is not bool:
        raise ValueError("invalid boolean")
    for group in (p.required, p.restricted):
        if not isinstance(group, list) or not all(isinstance(x, str) for x in group):
            raise ValueError("invalid list")
    if set(p.required) - NAMES or not isinstance(p.suppressions, list):
        raise ValueError("invalid policy keys")
    for s in p.suppressions:
        if set(s) != {"path", "rule", "reason"} or not all(isinstance(v, str) and v.strip() for v in s.values()):
            raise ValueError("invalid suppression")
        if s["rule"] not in {r.id for r in RULES}:
            raise ValueError("unknown rule")
    return p


def consolidate(rows: list[Finding]) -> list[Finding]:
    # Pair repeated observations on a line by position within each producer.
    counts: Counter = Counter()
    occurrences: Counter = Counter()
    merged = {}
    for f in sorted(rows, key=lambda f: (f.path, f.line, f.rule.id, f.scanner, f.column)):
        family = (f.path, f.rule.id, f.package, f.version, f.advisory)
        counter_key = (*family, f.line, f.scanner)
        index = counts[counter_key]
        counts[counter_key] += 1
        key = (*family, f.line, index)
        if key in merged:
            merged[key].provenance.append(f.scanner)
            continue
        stable_key = (*family, f.anchor)
        f.fingerprint = digest(*stable_key, occurrences[stable_key])
        occurrences[stable_key] += 1
        f.provenance = [f.scanner]
        merged[key] = f
    return list(merged.values())


def prioritize(f: Finding, sensitive: bool) -> None:
    base = {"unknown": 20, "low": 15, "medium": 40, "high": 65, "critical": 80}[f.rule.severity]
    f.factors = {"severity": base, "confidence": 5 if f.rule.confidence == "high" else 0,
                 "published_advisory": 5 if f.advisory else 0, "sensitive_project": 5 if sensitive else 0,
                 "new_to_baseline": 5 if f.status == "new" else 0}
    f.score = sum(f.factors.values())


def execute(scanner: Scanner, files: tuple[Source, ...]) -> Result:
    try:
        if not getattr(scanner, "enabled", True):
            return Result(scanner.name, "skipped", ["enable with --external"])
        if not scanner.available():
            return Result(scanner.name, "unavailable", ["scanner unavailable"])
        return scanner.scan(files)
    except Exception:
        return Result(scanner.name, "failed", ["scanner exception; output discarded"])


def baseline(report: dict) -> dict:
    return {"schema": 1, "coverage": {s["name"]: s["state"] for s in report["scanners"]},
            "entries": {f["fingerprint"]: f["provenance"] for f in report["findings"]}}


def load_baseline(path: Path) -> dict:
    data = json.loads(read_input(path))
    if data["schema"] != 1 or not isinstance(data["coverage"], dict) or not isinstance(data["entries"], dict):
        raise ValueError("invalid baseline")
    for key, value in data["entries"].items():
        if not re.fullmatch("[a-f0-9]{64}", key) or not isinstance(value, list) or not value or set(value) - NAMES:
            raise ValueError("invalid baseline entry")
    return data


def scan(root: Path, state: Path, offline: bool, external: bool, policy: Policy, previous: dict | None) -> dict[str, Any]:
    start = time.monotonic()
    timestamp = datetime.now(UTC).isoformat()
    files, discovery = inventory(root)
    scanners: list[Scanner] = [AstScanner(), Secrets(), Configuration(), Dependencies(state, offline),
                               Adapter("semgrep", external, root), Adapter("gitleaks", external, root)]
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(execute, s, files) for s in scanners]
        results = [discovery] + [future.result() for future in futures]
    metadata = {s.name: (s.version, s.scope) for s in scanners}
    metadata["inventory"] = ("1", "bounded repository traversal")
    states = {r.name: r.state for r in results}
    raw = [f for r in results for f in r.findings]
    rows = consolidate(raw)
    old = previous["entries"] if previous is not None else {}
    current = {f.fingerprint for f in rows}
    comparison: dict[str, list[str]] = defaultdict(list)
    packages = next(r.packages for r in results if r.name == "dependencies")
    restricted = {canonicalize_name(n) for n in policy.restricted}
    violations = sorted({"restricted dependency: "+p["name"] for p in packages if p["name"] in restricted})
    exclusions = {(s["path"], s["rule"]) for s in policy.suppressions}
    findings = []
    for f in rows:
        if previous is not None:
            f.status = "existing" if f.fingerprint in old else "new"
            comparison[f.status].append(f.fingerprint)
        prioritize(f, policy.sensitive)
        f.timestamp = timestamp
        suppressed = (f.path, f.rule.id) in exclusions
        limit = policy.fail_on
        if f.status == "new" and policy.fail_new and (not limit or LEVELS.index(policy.fail_new) < LEVELS.index(limit)):
            limit = policy.fail_new
        if not suppressed and ((limit and LEVELS.index(f.rule.severity) >= LEVELS.index(limit))
                               or (policy.fail_secrets and f.rule.category == "secret")):
            violations.append(f.fingerprint)
        record = asdict(f)
        record.pop("anchor")
        record["id"] = f.fingerprint
        record["description"] = DESCRIPTIONS[f.rule.id]
        record["suppressed"] = suppressed
        findings.append(record)
    for key in sorted(old.keys() - current):
        complete = states["inventory"] == "completed" and all(states[n] == "completed" for n in old[key])
        comparison["resolved" if complete else "unverified"].append(key)
    required = set(policy.required) | {"inventory", "ast", "secrets", "configuration"}
    gaps = sorted(n for n, status in states.items() if status == "failed" or
                  (n in required and status != "completed") or (external and n in {"semgrep", "gitleaks"} and status != "completed"))
    if policy.fail_new and previous is None:
        gaps.append("baseline required")
    if any(r.name == "dependencies" and (r.state == "failed" or
            any(d != "dependency intelligence incomplete" for d in r.diagnostics)) for r in results):
        gaps.append("dependency inventory")
    exit_code = 3 if gaps else 1 if violations else 0
    return dict(schema=1, timestamp=timestamp, duration_seconds=round(time.monotonic()-start, 6),
                files_analyzed=len(files), raw_findings=len(raw), severity=dict(Counter(f.rule.severity for f in rows)),
                scanners=[dict(name=r.name, version=metadata[r.name][0], scope=metadata[r.name][1], state=r.state, diagnostics=r.diagnostics) for r in results],
                packages=packages, findings=sorted(findings, key=lambda f: (-f["score"], f["fingerprint"])),
                baseline=dict(comparison) if previous is not None else None,
                policy=dict(exit_code=exit_code, violations=violations, incomplete=gaps),
                limitations=LIMITS)
