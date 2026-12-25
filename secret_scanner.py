#!/usr/bin/env python3
"""A local-only heuristic scanner for accidental credential exposure."""

import argparse
from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import re
import stat
import sys

DEFAULT_MAX_BYTES = 1024 * 1024  # 1 MiB
EXCLUDED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules",
    "__pycache__", ".pytest_cache", "dist", "build",
}
EXCLUDED_SUFFIXES = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf",
    ".zip", ".gz", ".tar", ".exe", ".dll", ".so", ".pyc",
}
ASSIGNMENT = re.compile(
    r'''(?ix)(?<![\w-])["']?(?:api[_-]?key|password|passwd|secret[_-]?key|'''
    r'''client[_-]?secret|access[_-]?token|auth[_-]?token|database[_-]?url)'''
    r'''["']?\s*[:=]\s*(?:"(?P<double>[^"\r\n]+)"|'''
    r"""'(?P<single>[^'\r\n]+)'|(?P<bare>[^\s,;#]+))"""
)
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")
AWS_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b")
PLACEHOLDERS = {
    "password", "changeme", "change_me", "your_password", "your_api_key",
    "example", "replace_me", "placeholder", "none", "null", "redacted",
    "your_token_here", "[redacted]", "****", "dummy", "test",
}


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    kind: str


@dataclass
class ScanResult:
    findings: list[Finding]
    scanned: int = 0
    skipped: int = 0
    errors: int = 0


def is_placeholder(value: str) -> bool:
    lowered = value.strip().casefold()
    return (
        lowered in PLACEHOLDERS
        or lowered.startswith(("${", "$env:", "process.env.", "os.getenv(", "os.environ[", "<"))
        or lowered in {"true", "false"}
        or len(lowered) < 4
    )


def check_line(line: str) -> set[str]:
    """Only classify; never return the matching text or captured values."""
    kinds = set()
    for match in ASSIGNMENT.finditer(line):
        value = next(x for x in match.groups() if x is not None)
        if not is_placeholder(value):
            kinds.add("credential_assignment")
    if PRIVATE_KEY.search(line):
        kinds.add("private_key_header")
    if AWS_KEY_ID.search(line):
        kinds.add("aws_access_key_id")
    if GITHUB_TOKEN.search(line):
        kinds.add("github_token_shape")
    return kinds


def scan(root: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> ScanResult:
    """Scan regular UTF-8 text files beneath an explicit root directory."""
    if root.is_symlink() or not root.is_dir():
        raise ValueError("root must be an existing directory, not a symlink")
    if max_bytes <= 0:
        raise ValueError("max_bytes must be positive")
    root = root.resolve()
    result = ScanResult([])
    # Walking with followlinks=False also avoids traversing directory symlinks.
    def walk_error(_error: OSError) -> None:
        result.errors += 1

    for directory, dirs, files in os.walk(root, topdown=True, followlinks=False, onerror=walk_error):
        base = Path(directory)
        keep = []
        for name in sorted(dirs):
            candidate = base / name
            if name in EXCLUDED_DIRS or candidate.is_symlink():
                result.skipped += 1
            else:
                keep.append(name)
        dirs[:] = keep
        for name in sorted(files):
            path = base / name
            try:
                info = path.lstat()
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_size > max_bytes
                    or path.suffix.lower() in EXCLUDED_SUFFIXES
                ):
                    result.skipped += 1
                    continue
                # O_NOFOLLOW prevents symlink substitution for the opened file on Linux.
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
                with os.fdopen(fd, "rb") as reader:
                    if not stat.S_ISREG(os.fstat(reader.fileno()).st_mode):
                        result.skipped += 1
                        continue
                    data = reader.read(max_bytes + 1)
                if len(data) > max_bytes or b"\x00" in data:
                    result.skipped += 1
                    continue
                try:
                    content = data.decode("utf-8")
                except UnicodeDecodeError:
                    result.skipped += 1
                    continue
                result.scanned += 1
                relative = path.relative_to(root).as_posix()
                for number, line in enumerate(content.splitlines(), start=1):
                    for kind in sorted(check_line(line)):
                        result.findings.append(Finding(relative, number, kind))
            except OSError:
                # Do not print exception details: paths or values could be sensitive.
                result.errors += 1
    result.findings.sort(key=lambda finding: (finding.file, finding.line, finding.kind))
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path, help="Local project directory to scan")
    parser.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES, help="Skip files larger than this (default: 1048576)")
    parser.add_argument("--json", action="store_true", help="Print JSON report instead of text")
    args = parser.parse_args(argv)
    try:
        report = scan(args.root, args.max_bytes)
    except (ValueError, OSError):
        print("Scan could not start: specify a readable directory and positive size limit.", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(asdict(report), indent=2, ensure_ascii=True))
    else:
        for finding in report.findings:
            # JSON quoting prevents terminal escape characters in file names.
            print(f"{json.dumps(finding.file, ensure_ascii=True)}:{finding.line}: {finding.kind}")
        print(f"Files scanned: {report.scanned}; skipped entries: {report.skipped}; errors: {report.errors}; findings: {len(report.findings)}")
    if report.errors:
        return 2
    return 1 if report.findings else 0


if __name__ == "__main__":
    sys.exit(main())
