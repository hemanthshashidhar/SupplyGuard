"""Inventory declarations without resolving, evaluating markers or installing packages."""
from contextlib import nullcontext
import json
import re
import sqlite3
import time
import tomllib
from dataclasses import replace
from pathlib import Path
from typing import Any

import httpx
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from .analysis import ADVISORY
from .model import Builtin, Finding, LEVELS, Result, Source
from .secrets import FORMAT, secret_values

TTL = 86400
MAX_QUERIES = 64
OSV = "https://api.osv.dev/v1/query"


def declarations(files: tuple[Source, ...], result: Result) -> list[dict[str, str]]:
    rows = []
    secrets = {v.casefold() for v in secret_values(files)}
    for src in files:
        name = Path(src.path).name
        specs: list[str] = []
        try:
            if name == "pyproject.toml":
                data = tomllib.loads(src.text)
                proj = data.get("project", {})
                groups = [proj.get("dependencies", []), *proj.get("optional-dependencies", {}).values()]
                for group in groups:
                    if not isinstance(group, list) or not all(isinstance(entry, str) for entry in group):
                        raise ValueError("invalid requirements list")
                    specs.extend(group)
                if "dependencies" in proj.get("dynamic", []) or "poetry" in data.get("tool", {}):
                    result.gap("dynamic or unsupported project dependencies")
            elif name in {"poetry.lock", "Pipfile.lock", "pdm.lock"}:
                result.gap("unsupported dependency lock format")
                continue
            elif name == "uv.lock":
                for p in tomllib.loads(src.text)["package"]:
                    if "registry" in p.get("source", {}):
                        specs.append(p["name"] + "==" + p["version"])
                    else:
                        specs.append(p["name"])
            elif name.startswith("requirements") and name.endswith(".txt"):
                specs = [line.split(" #", 1)[0].strip() for line in src.text.splitlines()
                         if line.strip() and not line.lstrip().startswith("#")]
            else:
                continue
            for spec in specs:
                try:
                    req = Requirement(spec)
                except InvalidRequirement:
                    result.gap("unsupported dependency declaration")
                    continue
                if FORMAT.search(req.name) or len(req.name) > 128 or any(v in req.name.casefold() for v in secrets):
                    result.gap("sensitive or oversized package identity")
                    continue
                pins = list(req.specifier)
                version = ""
                if len(pins) == 1 and pins[0].operator == "==" and "*" not in pins[0].version:
                    version = pins[0].version
                if FORMAT.search(version) or len(version) > 128 or any(v in version.casefold() for v in secrets):
                    result.gap("sensitive or oversized package version")
                    continue
                rows.append(dict(path=src.path, name=canonicalize_name(req.name), version=version,
                                 status="unchecked" if version else "unresolved"))
                if len(rows) >= 4096:
                    result.gap("dependency inventory budget exceeded")
                    return rows
        except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
            result.gap("invalid dependency manifest")
    return rows


def normalize(payload: dict[str, Any]) -> list[dict[str, Any]]:
    if not isinstance(payload, dict) or payload.get("next_page_token") or (payload and "vulns" not in payload) or "error" in payload:
        raise ValueError("incomplete OSV response")
    items = payload.get("vulns", [])
    if not isinstance(items, list):
        raise ValueError("invalid advisories")
    rows = []
    for item in items:
        aid = item["id"]
        if not re.fullmatch(r"[A-Za-z0-9.-]{1,100}", aid):
            raise ValueError("invalid advisory id")
        if item.get("withdrawn"):
            continue
        level = item.get("database_specific", {}).get("severity", "unknown").lower()
        vectors = [s["score"] for s in item.get("severity", [])
                   if re.fullmatch(r"(?:CVSS:[0-9.]+/)?[A-Za-z0-9:/.]{3,256}", s["score"])]
        rows.append(dict(id=aid, severity=level if level in LEVELS else "unknown", cvss=vectors))
    return rows


class Dependencies(Builtin):
    name = "dependencies"
    scope = "requirements*.txt, PEP 621 and uv.lock"

    def __init__(self, state: Path, offline: bool, transport: httpx.BaseTransport | None = None):
        self.state = state
        self.offline = offline
        self.transport = transport

    def scan(self, files: tuple[Source, ...]) -> Result:
        result = Result(self.name)
        result.packages = declarations(files, result)
        db = sqlite3.connect(self.state / "osv.sqlite", isolation_level=None)
        try:
            db.execute("CREATE TABLE IF NOT EXISTS cache (name,version,stamp,payload,PRIMARY KEY(name,version))")
            deadline = time.monotonic() + 20
            budget = MAX_QUERIES
            session = nullcontext(None) if self.offline else httpx.Client(
                transport=self.transport, trust_env=False, timeout=3
            )
            with session as client:
                for p in result.packages:
                    if not p["version"]:
                        continue
                    key = (p["name"], p["version"])
                    cached = db.execute("SELECT payload FROM cache WHERE name=? AND version=? AND stamp>?",
                                        (*key, time.time()-TTL)).fetchone()
                    try:
                        if cached:
                            entries = json.loads(cached[0])
                        elif client is None:
                            p["status"] = "data_unavailable"
                            continue
                        elif budget <= 0 or time.monotonic() >= deadline:
                            continue
                        else:
                            budget -= 1
                            body = {"version": key[1], "package": {"name": key[0], "ecosystem": "PyPI"}}
                            with client.stream("POST", OSV, json=body, headers={"Accept-Encoding": "identity"}) as resp:
                                if resp.status_code == 429:
                                    budget = 0
                                    result.gap("OSV rate limited")
                                resp.raise_for_status()
                                buf = bytearray()
                                for piece in resp.iter_raw():
                                    if len(buf)+len(piece) > 1048576 or time.monotonic() >= deadline:
                                        raise ValueError("OSV budget exceeded")
                                    buf.extend(piece)
                            entries = normalize(json.loads(buf))
                            db.execute("INSERT OR REPLACE INTO cache VALUES(?,?,?,?)",
                                       (*key, time.time(), json.dumps(entries)))
                        p["status"] = "vulnerable" if entries else "no_match"
                        for entry in entries:
                            result.add(Finding(self.name, replace(ADVISORY, severity=entry["severity"]),
                                p["path"], 1, package=key[0], version=key[1], advisory=entry["id"], cvss=tuple(entry["cvss"])))
                    except (ValueError, httpx.HTTPError, KeyError, TypeError, AttributeError):
                        p["status"] = "unchecked"
        finally:
            db.close()
        if any(p["status"] in {"unchecked", "unresolved", "data_unavailable"} for p in result.packages):
            result.gap("dependency intelligence incomplete")
        return result


def sbom(packages: list[dict[str, str]]) -> str:
    from cyclonedx.model.bom import Bom
    from cyclonedx.model.component import Component, ComponentType
    from cyclonedx.output.json import JsonV1Dot5
    from packageurl import PackageURL
    bom = Bom()
    for name, version in sorted({(p["name"], p["version"]) for p in packages}):
        bom.components.add(Component(name=name, version=version or None, type=ComponentType.LIBRARY,
                                     purl=PackageURL(type="pypi", name=name, version=version or None)))
    return JsonV1Dot5(bom).output_as_string()
