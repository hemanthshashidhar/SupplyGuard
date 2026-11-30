import ast
import math
import re
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import PurePosixPath
from .analysis import CONFIG, CREDENTIAL, TOKEN
from .model import Builtin, Finding, Result, Rule, Source

CONTEXT = re.compile(r"""(?i)\b(password|passwd|api[_-]?key|secret[_-]?key|access[_-]?token)\s*[:=]\s*["']?([A-Za-z0-9_+/=.@!-]{8,256})""")
FORMAT = re.compile(r"\b(?:AKIA[A-Z0-9]{16}|gh[pousr]_[a-zA-Z0-9]{36})\b")


def credential_name(name: str) -> bool:
    return bool(re.fullmatch(r"(?i)password|passwd|api_key|secret_key|access_token", name))


def candidates(text: str) -> Iterator[tuple[int, Rule, str]]:
    for num, line in enumerate(text.splitlines(), 1):
        for m in FORMAT.finditer(line):
            yield num, TOKEN, m[0]
        for m in CONTEXT.finditer(line):
            value = m[2]
            entropy = -sum((n/len(value))*math.log2(n/len(value)) for n in Counter(value).values())
            if entropy >= 3.0:
                yield num, CREDENTIAL, value


def secret_values(files: Iterable[Source]) -> set[str]:
    """Build a bounded, memory-only set for filtering exported metadata."""
    values: set[str] = set()
    for source in files:
        for _, _, value in candidates(source.text):
            values.add(value)
            if len(values) > 1024:
                return values
        if source.path.endswith(".py"):
            try:
                tree = ast.parse(source.text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                continue
            for node in ast.walk(tree):
                if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                    value = node.value.value
                    if isinstance(value, str) and len(value) >= 8 and any(
                        isinstance(t, ast.Name) and credential_name(t.id) for t in node.targets
                    ):
                        values.add(value)
                        if len(values) > 1024:
                            return values
    return values


class Secrets(Builtin):
    name = "secrets"
    scope = "inventoried text"
    def scan(self, files: tuple[Source, ...]) -> Result:
        result = Result(self.name)
        for source in files:
            for number, rule, _ in candidates(source.text):
                result.add(Finding(self.name, rule, source.path, number))
        return result


class Configuration(Builtin):
    name = "configuration"
    scope = "Dockerfile USER instructions"
    def scan(self, files: tuple[Source, ...]) -> Result:
        result = Result(self.name)
        for source in files:
            if PurePosixPath(source.path).name == "Dockerfile":
                for number, line in enumerate(source.text.splitlines(), 1):
                    if re.fullmatch(r"(?i)\s*USER\s+(root|0)(:\S+)?\s*", line):
                        result.add(Finding(self.name, CONFIG, source.path, number))
        return result
