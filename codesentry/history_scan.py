# history_scan.py
# Secrets that were committed once and later removed are still in the git history.
# Reads `git log -p` of a local repository; never runs anything from the repo.

import os
from typing import Dict, Iterable, List, Set, Tuple

from .git_read import COMMIT, PATCH, GitError, read_patch, run_git
from .scan_engine import Finding, _scan_lines, _excluder, by_importance, file_kind, read_ignore_file
from .rules_db import SEVERITY_ORDER

MAX_COMMITS = 5000
MAX_BYTES = 100_000_000
MAX_LINE = 2000
_SKIP_DIRS = {"node_modules", "venv", ".venv", "__pycache__", "dist", "build", "target", ".tox"}


class HistoryError(Exception):
    pass


def is_git_repo(path: str) -> bool:
    return os.path.isdir(path) and os.path.exists(os.path.join(path, ".git"))


def _git_log(path: str) -> str:
    try:
        out = run_git(path, "-c", "log.showRoot=true", "log", "--all", "--reverse", *PATCH,
                      f"-n{MAX_COMMITS}", f"--format={COMMIT}%H", "--", ".")
    except GitError as exc:
        raise HistoryError(f"could not read the git history: {exc}") from exc
    if len(out) > MAX_BYTES:
        raise HistoryError("the history is too large to scan")
    return out.decode("utf-8", errors="replace")


def _is_excluded(excluded, root: str, file: str) -> bool:
    """The file itself or any folder above it matches an exclude pattern (e.g. `tests`)."""
    parts = file.split("/")
    return any(excluded(os.path.join(root, *parts[:i])) for i in range(1, len(parts) + 1))


def scan_history(path: str, current: Iterable[Finding] = (), min_severity: str = "LOW",
                 exclude_globs: Iterable[str] = (), use_ignore_file: bool = True) -> List[Finding]:
    """Secret findings in lines that were ever added to the repo, reported once at the commit
    that added them. Honors --exclude and .codesentryignore like the normal scan. Secrets still
    present in the current files are skipped: the normal scan already reports those. Secrets are
    compared by their fingerprint, not by the masked snippet, so the old value of a secret that was
    changed in place is reported."""
    root = os.path.abspath(path)
    still_here: Set[Tuple[str, str]] = set()
    for f in current:
        rel = os.path.relpath(f.file, root).replace(os.sep, "/")
        still_here |= {(rel, f.fingerprint), (rel, f.rule_id)}      # rule_id: see below
    threshold = SEVERITY_ORDER[min_severity]
    globs = list(exclude_globs) + (read_ignore_file(root) if use_ignore_file else [])
    excluded = _excluder(root, globs)
    found: List[Finding] = []
    seen: Set[Tuple[str, str, str]] = set()
    skip: Dict[str, bool] = {}
    for commit, file, start, added in read_patch(_git_log(root)):
        if file not in skip:
            skip[file] = bool(set(file.split("/")) & _SKIP_DIRS) or _is_excluded(excluded, root, file)
        if skip[file]:
            continue
        # One hunk at a time: a private key does not go on in the next one.
        numbers = [start + i for i, line in enumerate(added) if len(line) < MAX_LINE]
        lines = [line for line in added if len(line) < MAX_LINE]
        for f in _scan_lines(lines, file_kind(file), file, file):
            if not f.rule_id.startswith("CS-SEC") or SEVERITY_ORDER[f.severity] < threshold:
                continue
            # No fingerprint: the diff has the BEGIN line of a private key but not the whole key.
            # Which key it is can't be told, so one still in the file is taken to be the same.
            secret = f.fingerprint or f.rule_id
            key = (f.rule_id, file, secret)
            if key in seen or (file, secret) in still_here:
                continue
            seen.add(key)
            f.line = numbers[f.line - 1]
            f.file = f"{file} (commit {commit[:7]})"
            f.fix += " It stays in the git history: revoke or rotate it."
            found.append(f)
    found.sort(key=by_importance)
    return found
