"""External tools see synthetic names in a private snapshot and a minimal environment."""
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
from .analysis import EVAL, TOKEN
from .model import Finding, Result, Source

RULE_DIR = Path(__file__).resolve().parent / "rules"


class Adapter:
    version = "1"
    scope = "private snapshot, bundled local rules"

    def __init__(self, name: str, enabled: bool, root: Path | None = None):
        self.name = name
        self.enabled = enabled
        # Ignore relative PATH entries (including the scanned working directory).
        roots = (Path("/usr/local/bin"), Path("/usr/bin"), Path(sys.executable).parent)
        search = os.pathsep.join(str(p) for p in roots if root is None or not p.resolve().is_relative_to(root.resolve()))
        self.binary = shutil.which(name, path=search)
        if self.binary and root and Path(self.binary).resolve().is_relative_to(root.resolve()):
            self.binary = None

    def available(self) -> bool:
        return bool(self.binary)

    def installed_version(self) -> str:
        if not self.binary:
            return "unavailable"
        import re
        with tempfile.TemporaryDirectory() as folder:
            with tempfile.TemporaryFile(dir=folder) as output:
                runner = Path(__file__).with_name("limit_exec.py")
                args = [sys.executable, "-I", str(runner), self.binary, "--version"]
                proc = subprocess.Popen(args, cwd=folder, env={"HOME": folder, "PATH": os.defpath,
                    "SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0"},
                    stdout=output, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, start_new_session=True)
                try:
                    if proc.wait(timeout=5):
                        return "version probe failed"
                except subprocess.TimeoutExpired:
                    return "version probe timeout"
                finally:
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    proc.wait()
                output.seek(0)
                match = re.search(rb"\bv?([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})\b", output.read(1024))
                return match[1].decode() if match else "version unknown"

    def scan(self, files: tuple[Source, ...]) -> Result:
        if not self.enabled:
            return Result(self.name, "skipped", ["enable with --external"])
        if not self.binary:
            return Result(self.name, "unavailable", ["executable missing"])
        with tempfile.TemporaryDirectory() as folder:
            work = Path(folder)
            target = work / "input"
            target.mkdir()
            paths = {}
            for i, src in enumerate(files):
                if self.name == "semgrep" and not src.path.endswith(".py"):
                    continue
                name = f"file{i}" + (".py" if src.path.endswith(".py") else ".txt")
                (target / name).write_text(src.text)
                paths[name] = src.path
            if not paths:
                return Result(self.name)
            out = work / "results.json"
            if self.name == "semgrep":
                args = ["scan", "--config", str(RULE_DIR / "semgrep.yml"), "--metrics=off", "--disable-version-check",
                        "--no-git-ignore", "--disable-nosem", "--no-rewrite-rule-ids", "--jobs=1", "--json", "--output", str(out), "input"]
            else:
                args = ["dir", "--config", str(RULE_DIR / "gitleaks.toml"), "--redact=100", "--ignore-gitleaks-allow", "--exit-code=0",
                        "--report-format=json", "--report-path", str(out), "input"]
            # Apply resource limits after forking in a fresh interpreter (thread-safe).
            runner = Path(__file__).with_name("limit_exec.py")
            proc = subprocess.Popen([sys.executable, "-I", str(runner), self.binary, *args], cwd=work,
                env={"HOME": folder, "PATH": os.defpath, "SEMGREP_SEND_METRICS": "off"}, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
            try:
                code = proc.wait(timeout=30)
            except subprocess.TimeoutExpired:
                return Result(self.name, "failed", ["scanner timeout"])
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
            if code or not out.is_file() or out.stat().st_size > 4*1024*1024:
                return Result(self.name, "failed", ["execution or output limit failure"])
            try:
                return self.parse(json.loads(out.read_bytes()), paths)
            except (ValueError, KeyError, TypeError, AttributeError):
                return Result(self.name, "failed", ["invalid tool output"])

    def parse(self, data, paths: dict[str, str]) -> Result:
        result = Result(self.name)
        semgrep = self.name == "semgrep"
        rows = data["results"] if semgrep else data
        if semgrep and data.get("errors"):
            result.gap("Semgrep reported scan errors")
        if not isinstance(rows, list):
            raise ValueError()
        for row in rows:
            path = Path(row["path"] if semgrep else row["File"])
            if path.parent not in (Path("."), Path("input")):
                raise ValueError()
            line = row["start"]["line"] if semgrep else row["StartLine"]
            if type(line) is not int or line < 1:
                raise ValueError()
            if (row["check_id"] if semgrep else row["RuleID"]) != ("supplyguard-eval" if semgrep else "sg-access-id"):
                raise ValueError()
            result.add(Finding(self.name, EVAL if semgrep else TOKEN, paths[path.name], line))
        return result
