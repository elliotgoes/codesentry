# changed_scan.py
# Report only what a change brings: --staged, what the next commit has, and --diff, what came after a
# branch, tag or commit. Both versions of each changed file are scanned, and what the old one already had
# is left out. Comparing findings and not lines means that moving code around brings nothing new.

import os
from collections import Counter
from typing import Dict, Iterable, Iterator, List, NamedTuple, Optional, Set

from .baseline import not_in
from .git_read import GitError, run_git
from .history_scan import is_excluded
from .rules_db import SEVERITY_ORDER
from .scan_engine import (DEFAULT_EXCLUDE_DIRS, MAX_FILE_BYTES, SCAN_EXTS, Finding, Ignored, SkippedFile,
                          _excluder, by_importance, file_kind, place_of, read_ignore_file, scan_file)

_REGULAR = ("100644", "100755")     # not a symbolic link (120000) nor a submodule (160000)
_ON_DISK = "on disk"


class ChangesError(Exception):
    pass


class _Change(NamedTuple):
    file: str                   # from the scanned folder, with "/"
    before: Optional[str]       # the id of each version in git. None: the file was not there
    after: Optional[str]        # _ON_DISK: the version in the folder


def _base(folder: str, ref: Optional[str]) -> str:
    """What to compare with: the last commit, or the one where this branch left `ref`, so that what `ref`
    got later does not count."""
    if ref is None:
        try:
            return run_git(folder, "rev-parse", "--verify", "--quiet", "HEAD^{commit}").decode().strip()
        except GitError:                                    # no commit yet: all of it is new
            return run_git(folder, "hash-object", "-t", "tree", "--stdin").decode().strip()
    hint = "In a CI, fetch the whole history first (fetch-depth: 0 in actions/checkout)"
    try:
        commit = run_git(folder, "rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}").decode().strip()
    except GitError as exc:
        raise ChangesError(f'"{ref}" is not a branch, tag or commit here. {hint}') from exc
    try:
        return run_git(folder, "merge-base", commit, "HEAD").decode().strip()
    except GitError as exc:
        raise ChangesError(f'"{ref}" and the current commit have no commit in common. {hint}') from exc


def _changes(folder: str, only: str, ref: Optional[str]) -> Iterator[_Change]:
    # diff-index and not `git diff`, which would run the filters of the repository (see run_git).
    listed = run_git(folder, "--literal-pathspecs", "diff-index", *(["--cached"] if ref is None else []),
                     "--raw", "-z", "--no-renames", "--relative", _base(folder, ref), "--", only)
    fields = iter(os.fsdecode(listed).split("\0"))
    for meta in fields:
        if not meta:
            break
        file = next(fields)
        mode_before, mode_after, before, after, status = meta[1:].split(" ")
        if status != "U":       # in conflict: git does not commit it like this
            yield _Change(file, before if mode_before in _REGULAR else None,
                          None if mode_after not in _REGULAR else after if ref is None else _ON_DISK)
    if ref is not None:         # files git does not know yet are changes too
        others = run_git(folder, "--literal-pathspecs", "ls-files", "--others", "--exclude-standard", "-z", "--", only)
        for file in filter(None, os.fsdecode(others).split("\0")):
            yield _Change(file, None, _ON_DISK)


def _contents(folder: str, ids: Set[str]) -> Dict[str, bytes]:
    """The contents of files kept in git, by their id."""
    wanted = sorted(ids)
    out = run_git(folder, "cat-file", "--batch", stdin="".join(f"{i}\n" for i in wanted).encode())
    contents, at = {}, 0
    for i in wanted:
        end = out.index(b"\n", at)
        kind, _, size = out[at:end].decode().partition(" ")[2].partition(" ")
        if kind == "missing":
            raise ChangesError("this is a partial clone, without some of the old versions. Run `git diff` with "
                               "the same commit once, so that git downloads them")
        contents[i] = out[end + 1:end + 1 + int(size)]
        at = end + 1 + int(size) + 1
    return contents


def _key(i: Ignored) -> tuple:
    """A finding is new when its line or its secret is, when a comment no longer ignores it, and when it
    goes from a test to production, which changes its confidence."""
    f = i.finding
    return f.rule_id, f.confidence, f.snippet, f.fingerprint, i.reason is None


def scan_changed(path: str, ref: Optional[str] = None, exclude_globs: Iterable[str] = (),
                 min_severity: str = "LOW", max_file_bytes: Optional[int] = MAX_FILE_BYTES,
                 skipped: Optional[List[SkippedFile]] = None, ignored: Optional[List[Ignored]] = None,
                 scanned: Optional[List[str]] = None) -> List[Finding]:
    """New findings in the files of `path` that changed: the staged ones, or since `ref` if given. The
    files that were looked at go to `scanned`."""
    folder, only = (path, ".") if os.path.isdir(path) else (os.path.dirname(path) or ".", os.path.basename(path))
    excluded = _excluder(folder, list(exclude_globs) + (read_ignore_file(folder) if only == "." else []))

    def is_scanned(file: str) -> bool:
        *folders, name = file.split("/")
        return (only != "." or file_kind(name) in SCAN_EXTS and not DEFAULT_EXCLUDE_DIRS.intersection(folders)
                ) and not is_excluded(excluded, folder, file)

    try:
        changes = [c for c in _changes(folder, only, ref) if is_scanned(c.file)]
        contents = _contents(folder, {i for c in changes for i in (c.before, c.after) if i and i != _ON_DISK})
    except GitError as exc:
        raise ChangesError(f"could not read what changed in {path}: {exc}") from exc

    def look(file: str, version: Optional[str], skipped: Optional[List[SkippedFile]] = None) -> List[Ignored]:
        """All that is in one version of a file. What no comment ignores has None as its reason."""
        if version is None:
            return []
        name = path if only != "." else os.path.join(path, *file.split("/"))
        silenced: List[Ignored] = []
        found = scan_file(name, max_file_bytes, skipped, place_of(name, path), silenced,
                          None if version == _ON_DISK else contents[version])
        return [Ignored(f, "", None) for f in found] + silenced

    added: List[Ignored] = []
    removed: Counter = Counter()
    for c in changes:           # first inside each file...
        known = Counter(map(_key, look(c.file, c.before)))
        added += not_in(known, look(c.file, c.after, skipped), _key)
        removed += known
    added = [i for i in not_in(removed, added, _key)        # ...then what went from one file to another
             if SEVERITY_ORDER[i.finding.severity] >= SEVERITY_ORDER[min_severity]]
    if ignored is not None:
        ignored += [i for i in added if i.reason is not None]
    if scanned is not None:
        scanned += [c.file for c in changes if c.after]
    return sorted((i.finding for i in added if i.reason is None), key=by_importance)
