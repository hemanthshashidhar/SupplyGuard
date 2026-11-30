"""Compare every output site to an independently maintained label manifest."""
from collections import Counter
import json
from pathlib import Path
from statistics import median
from tempfile import TemporaryDirectory
from supplyguard.engine import Policy, scan

ROOT = Path(__file__).resolve().parents[1]


def evaluate() -> dict:
    labels = json.loads((ROOT/"examples/labels.json").read_text())
    expected = Counter((p,int(n),r) for p, sites in labels.items() for n,r in sites.items())
    durations = []
    with TemporaryDirectory() as folder:
        for _ in range(5):
            report = scan(ROOT/"demo",Path(folder),True,False,Policy(),None)
            durations.append(report["duration_seconds"])
            if report["policy"]["exit_code"] != 0:
                raise RuntimeError("fixture analysis incomplete")
    found = Counter((f["path"],f["line"],f["rule"]["id"]) for f in report["findings"])
    tp = sum((expected & found).values())
    fp = sum((found - expected).values())
    fn = sum((expected - found).values())
    return dict(true_positives=tp,false_positives=fp,false_negatives=fn,precision=tp/(tp+fp),
                recall=tp/(tp+fn),files=report["files_analyzed"],before=report["raw_findings"],
                after=sum(found.values()),median_seconds=median(durations),durations_seconds=durations)


if __name__ == "__main__":
    metrics = evaluate()
    print(json.dumps(metrics,indent=2))
    raise SystemExit(int(bool(metrics["false_positives"] or metrics["false_negatives"])))
