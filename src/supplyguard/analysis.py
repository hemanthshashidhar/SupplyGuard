import ast
from .model import Builtin, Finding, Result, Rule, Source, digest


def rule(num: int, title: str, severity: str, confidence: str, cwe: int, fix: str, category: str = "code") -> Rule:
    return Rule(f"SG{num:03}", title, category, severity, confidence, f"CWE-{cwe}", fix)


EVAL = rule(1, "Dynamic Python evaluation", "high", "high", 95, "Parse a constrained data format.")
PICKLE = rule(2, "Object deserialization", "high", "high", 502, "Decode untrusted data with a schema.")
SHELL = rule(3, "Subprocess uses a shell", "high", "high", 78, "Pass an argument list with shell=False.")
COMMAND = rule(4, "Constructed shell command", "high", "medium", 78, "Use a fixed executable and separate arguments.")
HASH = rule(5, "Weak hash primitive", "medium", "medium", 328, "Use SHA-256 for integrity or a password KDF for passwords.")
TLS = rule(6, "TLS certificate verification disabled", "high", "high", 295, "Enable verification and configure a trusted CA.")
SQL = rule(7, "Constructed SQL expression", "high", "medium", 89, "Bind values with driver parameters.")
TEMP = rule(8, "Race-prone temporary filename", "medium", "high", 377, "Create the file atomically with NamedTemporaryFile.")
CREDENTIAL = rule(9, "Credential literal candidate", "high", "medium", 798, "Rotate the credential and inject a replacement at runtime.", "secret")
YAML = rule(10, "Unsafe YAML loader", "high", "high", 502, "Use safe_load or SafeLoader.")
TOKEN = rule(11, "Recognizable credential format", "high", "high", 798, CREDENTIAL.remediation, "secret")
CONFIG = rule(12, "Container explicitly runs as root", "medium", "high", 250, "Select an unprivileged runtime user.", "configuration")
ADVISORY = rule(13, "Published dependency advisory", "unknown", "high", 1395, "Review the advisory and select a verified fixed release.", "dependency")
RULES = (EVAL, PICKLE, SHELL, COMMAND, HASH, TLS, SQL, TEMP, CREDENTIAL, YAML, TOKEN, CONFIG, ADVISORY)


DESCRIPTIONS = dict(zip((r.id for r in RULES), (
    "The call interprets its argument as Python code.",
    "The decoder can instantiate Python objects while loading input.",
    "The subprocess explicitly requests shell interpretation.",
    "The argument to a shell API is assembled at the call site.",
    "This digest algorithm has known collision weaknesses.",
    "A literal False disables certificate verification for this client or request.",
    "The database call receives a formatted or combined SQL expression.",
    "The API returns a temporary path without creating its file.",
    "A credential-like assignment contains a literal value.",
    "The loader permits or may permit constructing Python objects.",
    "A token matches the structure of a supported credential format.",
    "The container build stage explicitly selects a privileged user.",
    "OSV returned an advisory for this exact PyPI name and version.",
), strict=True))


def constructed(node: ast.expr | None) -> bool:
    return isinstance(node, (ast.JoinedStr, ast.BinOp)) or (
        isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"
    )


class Visitor(ast.NodeVisitor):
    def __init__(self, path: str, result: Result):
        self.path = path
        self.result = result
        self.aliases: dict[str, str] = {}
        self.scope: list[str] = []

    def visit_scope(self, node: ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef) -> None:
        prior = self.aliases.copy()
        self.scope.append(node.name)
        self.generic_visit(node)
        self.scope.pop()
        self.aliases = prior

    visit_FunctionDef = visit_scope
    visit_AsyncFunctionDef = visit_scope
    visit_ClassDef = visit_scope

    def name(self, node: ast.AST | None) -> str:
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return self.name(node.value) + "." + node.attr
        return ""

    def visit_Import(self, node: ast.Import) -> None:
        for a in node.names:
            self.aliases[a.asname or a.name.split(".")[0]] = a.name if a.asname else a.name.split(".")[0]

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and not node.level:
            for a in node.names:
                self.aliases[a.asname or a.name] = node.module + "." + a.name

    def emit(self, rule: Rule, node: ast.expr | ast.stmt) -> None:
        f = Finding("ast", rule, self.path, node.lineno, node.col_offset + 1)
        f.anchor = digest(self.scope) if self.scope else ""
        self.result.add(f)

    def visit_Assign(self, node: ast.Assign) -> None:
        from .secrets import credential_name
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str) and len(node.value.value) >= 8:
            if any(isinstance(t, ast.Name) and credential_name(t.id) for t in node.targets):
                self.emit(CREDENTIAL, node)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        name = self.name(node.func)
        first = next(iter(node.args), None)
        kw = {k.arg: k.value for k in node.keywords}

        def literal(key: str, value: bool) -> bool:
            expr = kw.get(key)
            return isinstance(expr, ast.Constant) and expr.value is value

        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            self.emit(EVAL, node)
        if name in {"pickle.loads", "pickle.load", "dill.loads"}:
            self.emit(PICKLE, node)
        if name in {"subprocess.Popen", "subprocess.run", "subprocess.call", "subprocess.check_output", "subprocess.check_call"} and literal("shell", True):
            self.emit(SHELL, node)
        if name in {"os.system", "os.popen"} and constructed(first):
            self.emit(COMMAND, node)
        if name in {"hashlib.md5", "hashlib.sha1"} and not literal("usedforsecurity", False):
            self.emit(HASH, node)
        if name.startswith(("requests.", "httpx.")) and literal("verify", False):
            self.emit(TLS, node)
        if name.endswith((".execute", ".executemany")) and constructed(first):
            self.emit(SQL, node)
        if name == "tempfile.mktemp":
            self.emit(TEMP, node)
        if name in {"yaml.load", "yaml.unsafe_load"}:
            loader = kw.get("Loader") or (node.args[1] if len(node.args) > 1 else None)
            if self.name(loader) not in {"yaml.SafeLoader", "yaml.CSafeLoader"}:
                self.emit(YAML, node)
        self.generic_visit(node)


class AstScanner(Builtin):
    name = "ast"
    scope = "Python source"

    def scan(self, files: tuple[Source, ...]) -> Result:
        result = Result(self.name)
        for src in files:
            if src.path.endswith(".py"):
                try:
                    Visitor(src.path, result).visit(ast.parse(src.text))
                except (ValueError, SyntaxError, RecursionError, MemoryError):
                    result.gap("Python parsing incomplete")
        return result
