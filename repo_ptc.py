"""Lightweight local PTC (Programmatic Tool Calling) repo inspector.

Collapses multi-file search, Python AST symbol outlining, targeted symbol reads,
and git diff impact checks into a single bounded (<= 4 KB default) JSON/text output
so frontier orchestrator agents avoid multi-turn context bloat.

Security guardrail: refuses to read known secret/credential filenames by default.
"""

from __future__ import annotations

import argparse
import ast
import json
from pathlib import Path
import re
import stat
import subprocess
import sys
from typing import Any

# Generic secret/credential filename denylist. Extend it for your own project
# (e.g. add files that hold API keys or login passwords in plain text).
SECRET_FILENAME_PATTERNS = (
    re.compile(r"(?i)^\.env(?!(?:\.(?:example|sample|template))$).*"),
    re.compile(r"(?i)^auth\.json$"),
    re.compile(r"(?i)^\.?credentials?(\..+)?$"),        # credentials.json, .credentials.yaml
    re.compile(r"(?i).*token.*\.txt$"),                 # token.txt, bot-token.txt
    re.compile(r"(?i).*\.(pem|key|p12|pfx|keystore|jks)$"),
    re.compile(r"(?i)^id_(?:rsa|dsa|ecdsa|ed25519).*"),
    re.compile(r"(?i)^\.(netrc|pgpass|npmrc|pypirc)$"),
    re.compile(r"(?i)^(oauth_creds|google_accounts|service[-_]account.*)\.json$"),
    re.compile(r"(?i).*secret.*|.*credential.*|.*private.*key.*"),
)

SKIP_DIRS = frozenset({
    ".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
    "target", "dist", "build", ".tmp", "jobs", "staging",
})


def is_forbidden_secret_path(path: Path) -> bool:
    """Return True if path matches local secret/credential denylist."""
    name = path.name
    for pat in SECRET_FILENAME_PATTERNS:
        if pat.search(name):
            return True
    parts_lower = {p.lower() for p in path.parts}
    if ".ssh" in parts_lower or ".gnupg" in parts_lower or ".aws" in parts_lower:
        return True
    return False


def _ensure_safe_path(root: Path, rel_or_abs: str, *, allow_missing: bool = False) -> Path:
    p = Path(rel_or_abs)
    root = root.absolute()
    target = p if p.is_absolute() else root / p
    try:
        relative = target.relative_to(root)
    except ValueError as exc:
        raise PermissionError("Path escapes workspace root") from exc
    if ".." in relative.parts or any(":" in part for part in relative.parts):
        raise PermissionError("Parent traversal and alternate streams are blocked")

    current = root
    _checked_stat(current, check_secret=False)
    for part in relative.parts:
        current /= part
        try:
            _checked_stat(current)
        except FileNotFoundError:
            if not allow_missing:
                raise
    resolved = target.resolve(strict=not allow_missing)
    try:
        resolved.relative_to(root.resolve(strict=True))
    except ValueError as exc:
        raise PermissionError("Path escapes workspace root") from exc
    if not allow_missing or resolved.exists():
        _checked_stat(resolved, check_secret=bool(relative.parts))
    return resolved


def _checked_stat(path: Path, *, check_secret: bool = True):
    if check_secret and is_forbidden_secret_path(path):
        raise PermissionError(f"Blocked secret path: {path.name}")
    parts_lower = {p.lower() for p in path.parts}
    if ".ssh" in parts_lower or ".gnupg" in parts_lower or ".aws" in parts_lower:
        raise PermissionError(f"Blocked secret directory: {path.name}")
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise PermissionError("Symlinks and reparse points are blocked")
    return info


def outline_python_file(path: Path) -> dict[str, Any]:
    """Return compact AST outline (classes, methods, functions, line ranges)."""
    if is_forbidden_secret_path(path):
        raise PermissionError(f"Blocked secret path: {path.name}")
    src = path.read_text(encoding="utf-8-sig", errors="replace")
    tree = ast.parse(src, filename=str(path))
    symbols: list[dict[str, Any]] = []

    def _sig(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
        args = [a.arg for a in node.args.posonlyargs + node.args.args]
        if node.args.vararg:
            args.append(f"*{node.args.vararg.arg}")
        args.extend(a.arg for a in node.args.kwonlyargs)
        if node.args.kwarg:
            args.append(f"**{node.args.kwarg.arg}")
        prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
        return f"{prefix}{node.name}({', '.join(args)})"

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            symbols.append({
                "kind": "function",
                "name": node.name,
                "sig": _sig(node),
                "lines": [node.lineno, getattr(node, "end_lineno", node.lineno)],
            })
        elif isinstance(node, ast.ClassDef):
            methods = []
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    methods.append({
                        "name": item.name,
                        "sig": _sig(item),
                        "lines": [item.lineno, getattr(item, "end_lineno", item.lineno)],
                    })
            symbols.append({
                "kind": "class",
                "name": node.name,
                "lines": [node.lineno, getattr(node, "end_lineno", node.lineno)],
                "methods": methods,
            })

    return {
        "file": str(path),
        "total_lines": len(src.splitlines()),
        "symbols": symbols,
    }


def read_python_symbol(path: Path, symbol_name: str) -> dict[str, Any]:
    """Read only the exact line slice of `ClassName`, `func`, or `ClassName.method`."""
    if is_forbidden_secret_path(path):
        raise PermissionError(f"Blocked secret path: {path.name}")
    src = path.read_text(encoding="utf-8-sig", errors="replace")
    lines = src.splitlines()
    tree = ast.parse(src, filename=str(path))
    parts = symbol_name.split(".")

    target_node = None
    if len(parts) == 1:
        for node in tree.body:
            if getattr(node, "name", None) == parts[0]:
                target_node = node
                break
    elif len(parts) == 2:
        cls_name, method_name = parts
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == cls_name:
                for item in node.body:
                    if getattr(item, "name", None) == method_name:
                        target_node = item
                        break
    if target_node is None:
        raise KeyError(f"Symbol '{symbol_name}' not found in {path}")
    start = target_node.lineno
    end = getattr(target_node, "end_lineno", start)
    numbered = "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, end + 1))
    return {"file": str(path), "symbol": symbol_name, "lines": [start, end], "code": numbered}


def search_workspace(
    root: Path,
    pattern: str,
    *,
    glob: str = "*.py",
    max_matches: int = 40,
) -> dict[str, Any]:
    """Regex search across non-secret workspace files, returning compact line hits."""
    rx = re.compile(pattern)
    hits: list[dict[str, Any]] = []
    files_scanned = 0
    truncated = False

    root = root.absolute()
    pending = [root]
    visited = set()
    while pending and not truncated:
        entry = pending.pop()
        try:
            checked = _ensure_safe_path(root, str(entry))
            info = _checked_stat(checked)
            if stat.S_ISDIR(info.st_mode):
                if entry != root and (entry.name in SKIP_DIRS or entry.name.startswith(".")):
                    continue
                identity = (info.st_dev, info.st_ino) if info.st_ino else checked
                if identity in visited:
                    continue
                visited.add(identity)
                children = sorted(checked.iterdir(), key=lambda p: p.name.lower(), reverse=True)
                pending.extend(entry / child.name for child in children)
            elif stat.S_ISREG(info.st_mode) and entry.match(glob):
                content = checked.read_text(encoding="utf-8-sig", errors="replace")
                files_scanned += 1
                for idx, line in enumerate(content.splitlines(), 1):
                    if rx.search(line):
                        hits.append({
                            "file": str(entry.relative_to(root)),
                            "line": idx,
                            "text": line.strip()[:160],
                        })
                        if len(hits) >= max_matches:
                            truncated = True
                            break
        except (OSError, RuntimeError):
            continue
    return {
        "pattern": pattern,
        "glob": glob,
        "files_scanned": files_scanned,
        "match_count": len(hits),
        "truncated": truncated,
        "hits": hits,
    }


def git_diff_summary(root: Path, ref: str = "HEAD") -> dict[str, Any]:
    """Compact git status + numstat summary for quick impact awareness."""
    if not ref or ref.startswith("-"):
        raise ValueError("Invalid Git ref")
    git = ["git", "-C", str(root)]
    revision = subprocess.run(
        [*git, "rev-parse", "--verify", "--end-of-options", f"{ref}^{{tree}}"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
    )
    if revision.returncode:
        return {"ref": ref, "rc": revision.returncode, "changed_files": 0, "files": []}
    res = subprocess.run(
        [*git, "diff", "--numstat", revision.stdout.strip(), "--"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
    )
    rows = []
    for line in res.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            rows.append({"added": parts[0], "deleted": parts[1], "file": parts[2]})
    return {"ref": ref, "rc": res.returncode, "changed_files": len(rows), "files": rows[:60]}


def clamp_output(payload: Any, max_bytes: int = 4096) -> str:
    """Serialize to compact JSON strictly bounded within max_bytes UTF-8."""
    if max_bytes < 0:
        raise ValueError("max_bytes must be nonnegative")

    def serialize(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))

    raw = serialize(payload)
    encoded = raw.encode("utf-8", errors="backslashreplace")
    if len(encoded) <= max_bytes:
        return encoded.decode("utf-8")
    raw = encoded.decode("utf-8")
    notice = {"truncated": True, "original_bytes": len(encoded), "max_bytes": max_bytes}
    result = serialize(notice)
    if len(result) > max_bytes:
        return "{}" if max_bytes >= 2 else "0"[:max_bytes]
    low, high = 0, min(len(raw), max_bytes)
    while low <= high:
        middle = (low + high) // 2
        candidate = serialize({**notice, "preview": raw[:middle]})
        if len(candidate.encode("utf-8")) <= max_bytes:
            result = candidate
            low = middle + 1
        else:
            high = middle - 1
    return result


def print_clamped(payload: Any, max_bytes: int = 4096) -> None:
    newline = "\n" if max_bytes >= 2 else ""
    output = clamp_output(payload, max_bytes - len(newline)) + newline
    stream = getattr(sys.stdout, "buffer", None)
    if stream is None:
        sys.stdout.write(output)
    else:
        stream.write(output.encode("utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Lightweight local PTC repo inspector")
    parser.add_argument("--root", default=".", help="Workspace root directory")
    parser.add_argument("--max-bytes", type=int, default=4096, help="Max UTF-8 output bytes")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_out = sub.add_parser("outline", help="Python AST symbol outline for 1+ files")
    p_out.add_argument("files", nargs="+")

    p_sym = sub.add_parser("symbol", help="Read exact line range of one Python symbol")
    p_sym.add_argument("file")
    p_sym.add_argument("symbol")

    p_srch = sub.add_parser("search", help="Regex search across workspace files")
    p_srch.add_argument("pattern")
    p_srch.add_argument("--glob", default="*.py")
    p_srch.add_argument("--max-matches", type=int, default=40)

    p_diff = sub.add_parser("diff", help="Compact git diff numstat")
    p_diff.add_argument("--ref", default="HEAD")

    args = parser.parse_args(argv)
    if args.max_bytes < 0:
        parser.error("--max-bytes must be nonnegative")
    root = Path(args.root)

    if args.cmd == "outline":
        result = [outline_python_file(_ensure_safe_path(root, f)) for f in args.files]
    elif args.cmd == "symbol":
        result = read_python_symbol(_ensure_safe_path(root, args.file), args.symbol)
    elif args.cmd == "search":
        result = search_workspace(root, args.pattern, glob=args.glob, max_matches=args.max_matches)
    elif args.cmd == "diff":
        try:
            result = git_diff_summary(root, args.ref)
        except ValueError as exc:
            parser.error(str(exc))
    else:
        raise ValueError(f"Unknown command: {args.cmd}")

    print_clamped(result, max_bytes=args.max_bytes)
    return result["rc"] if args.cmd == "diff" else 0


if __name__ == "__main__":
    raise SystemExit(main())
