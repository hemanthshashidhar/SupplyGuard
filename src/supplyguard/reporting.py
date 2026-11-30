import html
import json
from pathlib import Path
import sqlite3
from urllib.parse import quote


def history_db(state: Path) -> sqlite3.Connection:
    db = sqlite3.connect(state / "history.sqlite")
    version = db.execute("PRAGMA user_version").fetchone()[0]
    if version not in {0, 1}:
        db.close()
        raise ValueError("unsupported history schema")
    db.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY,stamp TEXT,report TEXT)")
    db.execute("PRAGMA user_version=1")
    return db


def sarif(report: dict) -> dict:
    results = []
    rules = {}
    for f in report["findings"]:
        r = f["rule"]
        rules[r["id"]] = {"id": r["id"], "shortDescription": {"text": r["title"]},
                          "help": {"text": r["remediation"]}, "properties": {"tags": [r["cwe"]]}}
        loc = {"artifactLocation": {"uri": quote(f["path"])}, "region": {"startLine": f["line"]}}
        item = {"ruleId": r["id"], "level": {"unknown": "note", "low": "note", "medium": "warning",
                "high": "error", "critical": "error"}[r["severity"]], "message": {"text": r["title"]},
                "locations": [{"physicalLocation": loc}], "partialFingerprints": {"supplyguard/v1": f["fingerprint"]},
                "properties": {"risk": f["factors"], "provenance": f["provenance"], "advisory": f["advisory"]}}
        if f["suppressed"]:
            item["suppressions"] = [{"kind": "external"}]
        if f["status"] in {"existing", "new"}:
            item["baselineState"] = "unchanged" if f["status"] == "existing" else "new"
        results.append(item)
    run = {"tool": {"driver": {"name": "SupplyGuard", "version": "0.1.0", "rules": list(rules.values())}},
           "results": results, "properties": {k: v for k, v in report.items() if k not in {"findings", "packages"}}}
    return {"version": "2.1.0", "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json", "runs": [run]}


def terminal(r: dict) -> str:
    lines = [f"SupplyGuard | {r['files_analyzed']} files | {len(r['findings'])} findings | {r['duration_seconds']:.3f}s",
             "Coverage   " + "   ".join(s["name"]+"="+s["state"] for s in r["scanners"]),
             "Severity   " + json.dumps(r["severity"])]
    for f in r["findings"]:
        rule = f["rule"]
        lines.extend([f"{rule['id']} {rule['severity']:8} {f['path']}:{f['line']}  {rule['title']}",
                      f"  {f['score']} points {f['factors']} | {f['status']} | suppressed={f['suppressed']}",
                      "  "+rule["remediation"]])
    lines.extend(["Policy "+json.dumps(r["policy"]), "Baseline "+json.dumps(r["baseline"]), *r["limitations"]])
    return "\n".join(lines)


def html_report(report: dict) -> str:
    esc = html.escape
    scanners = "".join(
        f"<tr><th>{esc(s['name'])}</th><td>{esc(s['state'])}</td>"
        f"<td>{esc(', '.join(s['diagnostics']))}</td></tr>" for s in report["scanners"]
    )
    findings = []
    for finding in report["findings"]:
        rule = finding["rule"]
        factors = ", ".join(f"{name} +{points}" for name, points in finding["factors"].items() if points)
        findings.append(
            f"<article><h3>{esc(rule['id'])} · {esc(rule['title'])}</h3>"
            f"<p><code>{esc(finding['path'])}:{int(finding['line'])}</code> · {esc(rule['severity'])} severity · "
            f"{esc(rule['confidence'])} confidence · {esc(rule['cwe'])}</p>"
            f"<p>{esc(finding['description'])} {esc(rule['remediation'])}</p>"
            f"<p>Priority {int(finding['score'])} ({esc(factors)}). Sources: {esc(', '.join(finding['provenance']))}.</p>"
            f"<p>Baseline: {esc(finding['status'])}. Suppressed: {bool(finding['suppressed'])}.</p></article>"
        )
    policy = report["policy"]
    comparison = report["baseline"]
    changes = "No baseline supplied." if comparison is None else ", ".join(
        f"{len(keys)} {esc(label)}" for label, keys in comparison.items()
    ) or "No changes."
    levels = " · ".join(f"{int(count)} {esc(level)}" for level, count in report["severity"].items())
    limitations = "".join(f"<li>{esc(item)}</li>" for item in report["limitations"])
    return (
        '<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" '
        'content="width=device-width, initial-scale=1"><title>SupplyGuard scan</title><style>'
        'body{max-width:58rem;margin:auto;padding:2rem;font:1rem/1.6 system-ui;color:#152d39}'
        'h1,h2{line-height:1.2}table{border-collapse:collapse;width:100%}td,th{text-align:left;'
        'border-bottom:1px solid #bccdd5;padding:.4rem}article{border-top:2px solid #567987}'
        'code{overflow-wrap:anywhere}article p{margin:.4rem 0}</style></head><body><main>'
        f"<h1>SupplyGuard security assessment</h1><p>{esc(report['timestamp'])}</p>"
        f"<p>{int(report['files_analyzed'])} files · {len(findings)} findings · {levels}</p>"
        f"<h2>Policy decision</h2><p>Exit {int(policy['exit_code'])} · {len(policy['violations'])} violations. "
        f"Incomplete requirements: {esc(', '.join(policy['incomplete']) or 'none')}.</p>"
        f"<p>{esc(', '.join(policy['violations']))}</p><h2>Baseline</h2><p>{changes}</p>"
        f"<h2>Coverage</h2><table><tr><th>Scanner</th><th>Status</th><th>Diagnostics</th></tr>{scanners}</table>"
        f"<h2>Findings</h2>{''.join(findings) or '<p>No observations.</p>'}"
        f"<h2>Limitations</h2><ul>{limitations}</ul></main></body></html>"
    )


def render(report: dict, fmt: str) -> str:
    if fmt == "sarif":
        return json.dumps(sarif(report), indent=2)
    if fmt == "json":
        return json.dumps(report, indent=2)
    if fmt == "html":
        return html_report(report)
    return terminal(report)
