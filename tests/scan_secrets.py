"""Fail if a file in this repository looks like it holds a secret or personal data.

A simple safety net, not a replacement for GitHub's secret scanning.
"""
import re
import subprocess
import sys
from pathlib import Path

PATTERNS = {
    "private key": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "AWS access key": r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b",
    "GitHub token": r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,})",
    "assigned secret": r"(?i)\b(?:password|passwd|secret|token|api_?key)\s*[=:]\s*['\"][^'\"\s]{8,}",
    "AWS account number": r"(?<!\d)(?!123456789012)\d{12}(?!\d)",
    "13-digit ID number": r"(?<!\d)\d{13}(?!\d)",
    "email address": r"[\w.+-]+@(?!example\.(?:com|org|net)\b)[\w-]+(?:\.[\w-]+)*\.[A-Za-z]{2,}\b",
}


def scan(text):
    """Return (line number, kind) for each suspicious line. Never the value."""
    return [
        (number, kind)
        for number, line in enumerate(text.splitlines(), 1)
        for kind, pattern in PATTERNS.items()
        if re.search(pattern, line)
    ]


def main():
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        check=True, capture_output=True, text=True,
    ).stdout
    found = 0
    files = [Path(name) for name in listed.split("\0") if name]
    for path in files:
        if not path.is_file():
            continue
        for number, kind in scan(path.read_text(errors="replace")):
            print(f"{path}:{number}: possible {kind}")
            found += 1
    print(f"Scanned {len(files)} files, {found} possible problems")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
