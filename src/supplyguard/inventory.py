"""Linux/POSIX descriptor-relative traversal with no symlink following."""
import io
import tokenize
import os
import re
import stat
from pathlib import Path
from .model import Result, Source

IGNORE = {".git", ".venv", "venv", "__pycache__", "node_modules", ".tox", ".supplyguard", "dist", "build"}
EXT = {".py", ".txt", ".toml", ".lock", ".yaml", ".yml", ".json", ".ini", ".cfg", ".env", ".sh", ".js", ".ts"}
MAX_FILE = 256 * 1024
MAX_TOTAL = 16 * 1024 * 1024
MAX_ENTRIES = 12000
DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def within_parser_budget(text: str) -> bool:
    count = 0
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            count += 1
            if count > 512:
                return False
            if token.type == tokenize.NEWLINE:
                count = 0
    except (tokenize.TokenError, SyntaxError):
        return False
    return True


def inventory(root: Path) -> tuple[tuple[Source, ...], Result]:
    files: list[Source] = []
    result = Result("inventory")
    total = entries = lines = 0

    def visit(fd: int, prefix: str, depth: int) -> None:
        nonlocal total, entries, lines
        with os.scandir(fd) as it:
            for entry in it:
                entries += 1
                if entries > MAX_ENTRIES or total >= MAX_TOTAL or lines >= 80000 or len(files) >= 2048:
                    result.gap("inventory budget exceeded")
                    break
                name = entry.name
                path = prefix + name
                if name in IGNORE or entry.is_symlink():
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if depth >= 20:
                            result.gap("directory depth limit")
                            continue
                        child = os.open(name, DIR, dir_fd=fd)
                        try:
                            visit(child, path + "/", depth + 1)
                        finally:
                            os.close(child)
                    elif (Path(name).suffix.lower() in EXT or name in {".env", "Dockerfile"}) and entry.is_file(follow_symlinks=False):
                        with os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd), "rb") as f:
                            info = os.fstat(f.fileno())
                            if not stat.S_ISREG(info.st_mode) or info.st_size > min(MAX_FILE, MAX_TOTAL-total):
                                result.gap("file size or type limit")
                                continue
                            data = f.read(min(MAX_FILE, MAX_TOTAL-total) + 1)
                        total += len(data)
                        if len(data) > MAX_FILE or total > MAX_TOTAL:
                            result.gap("file size limit")
                            continue
                        # Restrict exported coordinates; conceal token-like filenames.
                        if not re.fullmatch(r"[A-Za-z0-9._ /-]{1,512}", path) or re.search(r"[A-Za-z0-9_-]{24,}|AKIA[A-Z0-9]{16}", path):
                            result.gap("unsafe or sensitive filename omitted")
                            continue
                        lines += data.count(b"\n") + 1
                        if lines > 80000:
                            result.gap("line count limit")
                            continue
                        text = data.decode("utf-8")
                        if path.endswith(".py") and not within_parser_budget(text):
                            result.gap("Python token budget or lexical error")
                            continue
                        files.append(Source(path, text))
                except (OSError, UnicodeError):
                    result.gap("unreadable or non-UTF8 entry")
    fd = os.open(root, DIR)
    try:
        visit(fd, "", 0)
    finally:
        os.close(fd)
    from .secrets import secret_values
    values = secret_values(files)
    if len(values) > 1024:
        result.gap("credential candidate budget exceeded")
        return (), result
    safe = []
    for source in files:
        if any(value in source.path for value in values):
            result.gap("sensitive filename omitted")
        else:
            safe.append(source)
    return tuple(sorted(safe, key=lambda s: s.path)), result
