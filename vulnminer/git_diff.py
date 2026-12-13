"""Obtención mínima y segura de archivos/hunks para el gate de CI."""

import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ChangedFile:
    path: str
    status: str
    line_start: int
    line_end: int


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=60,
    ).stdout


def changed_files(repo: Path, base: str, head: str) -> list[ChangedFile]:
    """Lista archivos cambiados e intenta localizar el rango añadido."""
    repo = repo.resolve()
    names = _git(repo, "diff", "--name-status", "--diff-filter=AMR", f"{base}...{head}")
    hunks = _git(repo, "diff", "--unified=0", "--diff-filter=AMR", f"{base}...{head}")
    ranges: dict[str, list[tuple[int, int]]] = {}
    current = None
    for raw in hunks.splitlines():
        if raw.startswith("+++ b/"):
            current = raw[6:].strip()
            ranges.setdefault(current, [])
        elif raw.startswith("@@") and current:
            import re
            match = re.search(r"\+(\d+)(?:,(\d+))?", raw)
            if match:
                start = int(match.group(1))
                count = int(match.group(2) or "1")
                ranges[current].append((start, max(start, start + count - 1)))

    result = []
    for raw in names.splitlines():
        if not raw:
            continue
        fields = raw.split("\t")
        status = fields[0]
        path = fields[-1]
        start, end = (1, 1)
        if ranges.get(path):
            start = min(item[0] for item in ranges[path])
            end = max(item[1] for item in ranges[path])
        result.append(ChangedFile(path, status, start, end))
    return result


def full_files(repo: Path) -> list[ChangedFile]:
    repo = repo.resolve()
    output = _git(repo, "ls-files", "-co", "--exclude-standard")
    return [ChangedFile(path, "A", 1, 1) for path in output.splitlines() if path]
